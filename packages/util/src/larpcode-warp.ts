import { lookup } from "node:dns/promises"
import { setTimeout as delay } from "node:timers/promises"
import { execFile } from "node:child_process"
import { appendFileSync, mkdirSync } from "node:fs"
import { homedir } from "node:os"
import path from "node:path"
import { findWarp } from "./larpcode-dependencies.js"

// Cloudflare WARP control used by both the automatic free-limit rotation and
// the manual Reset action.
//
// Restore the original connection state after the probe, including on failure.
// The sequence is deliberately ordered:
//   1. make sure WARP is connected before measuring the "before" address;
//   2. disconnect fully and wait for the daemon to report it;
//   3. replace the free registration (or rotate tunnel keys when the account is
//      not a free consumer registration);
//   4. connect again and poll until the daemon reports Connected;
//   5. probe the egress address and report whether it actually changed.
//
// `warp-cli connect` returns before the tunnel is usable, so every wait is a
// poll on `warp-cli status`, never a fixed sleep.

export type WarpState = "connected" | "connecting" | "disconnected" | "unknown"

export type WarpCycleOutcome =
  | { status: "rotated"; ip_before: string; ip_after: string; steps: string[] }
  | { status: "same_ip"; ip: string; ip_before: string; ip_after: string; steps: string[] }
  | { status: "unverified"; ip_before: string | null; ip_after: string | null; steps: string[] }
  | { status: "skipped"; reason: string }
  | { status: "failed"; step: string; error: string; ip_before?: string | null; steps: string[] }

export type WarpRotationOptions = {
  /** Diagnostic sink. Defaults to <data>/opencode/log/larpcode-diag.log. */
  log?: (line: string) => void
  /** How long to wait for `warp-cli status` to report Connected. */
  connectTimeoutMs?: number
  /** How long to retry the egress probe after the tunnel reports Connected. */
  probeTimeoutMs?: number
}

type CommandResult = {
  code: number
  stdout: string
  stderr: string
  error?: string
}

const CONNECT_TIMEOUT_MS = 45_000
const PROBE_TIMEOUT_MS = 20_000
const STATUS_TIMEOUT_MS = 10_000
const COMMAND_TIMEOUT_MS = 25_000
const ANSI = /\u001b\[[0-9;]*m/g

function diagPath(): string {
  const data = process.env.XDG_DATA_HOME || path.join(homedir(), ".local", "share")
  return path.join(data, "opencode", "log", "larpcode-diag.log")
}

function defaultLog(line: string): void {
  try {
    const file = diagPath()
    mkdirSync(path.dirname(file), { recursive: true })
    appendFileSync(file, `${new Date().toISOString()} ${line}\n`, { encoding: "utf8" })
  } catch {
    /* diagnostics must never break rotation */
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

function clean(value: string): string {
  return value.replace(ANSI, "").trim()
}

function oneLine(value: string): string {
  const text = clean(value).replace(/\r?\n/g, " | ")
  return text.length > 240 ? `${text.slice(0, 240)}â€¦` : text
}

function runWarp(warp: string, args: string[], timeoutMs = COMMAND_TIMEOUT_MS): Promise<CommandResult> {
  return new Promise((resolve) => {
    execFile(
      warp,
      ["--accept-tos", ...args],
      { windowsHide: true, timeout: timeoutMs, maxBuffer: 1024 * 1024, encoding: "utf8" },
      (error, stdout, stderr) => {
        const code =
          error === null
            ? 0
            : typeof (error as { code?: unknown }).code === "number"
              ? (error as { code: number }).code
              : 1
        resolve({
          code,
          stdout: clean(String(stdout ?? "")),
          stderr: clean(String(stderr ?? "")),
          error: error?.message,
        })
      },
    )
  })
}

function parseStatus(raw: string): WarpState {
  const text = clean(raw)
  if (/Status update:\s*Connected/i.test(text) && !/Connecting/i.test(text)) return "connected"
  if (/Status update:\s*Connecting/i.test(text) || /Performing connectivity checks/i.test(text)) return "connecting"
  if (/Status update:\s*Disconnected/i.test(text)) return "disconnected"
  return "unknown"
}

export type WarpStatus = {
  state: WarpState
  raw: string
}

export async function readWarpStatus(): Promise<WarpStatus | undefined> {
  const warp = findWarp()
  if (!warp) return undefined
  const result = await runWarp(warp, ["status"], STATUS_TIMEOUT_MS)
  const raw = result.stdout || result.stderr
  return { state: parseStatus(raw), raw: oneLine(raw) }
}

async function readStatus(warp: string): Promise<WarpStatus> {
  const result = await runWarp(warp, ["status"], STATUS_TIMEOUT_MS)
  const raw = result.stdout || result.stderr
  return { state: parseStatus(raw), raw: oneLine(raw) }
}

async function waitForState(warp: string, wanted: WarpState, timeoutMs: number): Promise<WarpStatus> {
  const deadline = Date.now() + timeoutMs
  let status = await readStatus(warp)
  while (status.state !== wanted && Date.now() < deadline) {
    await sleep(750)
    status = await readStatus(warp)
  }
  return status
}

// Probe the address the outside world sees. 1.1.1.1's trace endpoint is the
// most reliable through WARP, with the other two as fallbacks for networks
// that block the anycast address.
async function probeEgressIp(timeoutMs: number): Promise<string | null> {
  const urls = [
    "https://1.1.1.1/cdn-cgi/trace",
    "https://www.cloudflare.com/cdn-cgi/trace",
    "https://api.ipify.org",
  ]
  for (const url of urls) {
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), timeoutMs)
    try {
      const response = await fetch(url, {
        signal: controller.signal,
        headers: { "cache-control": "no-cache" },
      })
      if (!response.ok) continue
      const text = (await response.text()).trim()
      if (url.endsWith("api.ipify.org")) {
        if (/^[0-9a-fA-F:.]+$/.test(text)) return text
        continue
      }
      const match = /(?:^|\n)ip=([^\r\n]+)/.exec(text)
      if (match) return match[1].trim()
    } catch {
      /* try the next probe */
    } finally {
      clearTimeout(timer)
    }
  }
  return null
}

async function registrationMissing(warp: string): Promise<boolean> {
  const result = await runWarp(warp, ["registration", "show"], STATUS_TIMEOUT_MS)
  return result.code !== 0 && /missing registration/i.test(`${result.stdout}\n${result.stderr}`)
}

async function ensureConnected(
  warp: string,
  log: (line: string) => void,
  steps: string[],
  timeoutMs: number,
): Promise<WarpStatus> {
  const current = await readStatus(warp)
  steps.push(`status before connect=${current.state}`)
  if (current.state === "connected") return current

  if (await registrationMissing(warp)) {
    const created = await runWarp(warp, ["registration", "new"], 35_000)
    steps.push(`registration new (bootstrap) code=${created.code} out=${oneLine(created.stdout || created.stderr)}`)
    log(`[warp] bootstrap registration code=${created.code}`)
  }

  const connected = await runWarp(warp, ["connect"], 20_000)
  steps.push(`connect code=${connected.code} out=${oneLine(connected.stdout || connected.stderr)}`)
  log(`[warp] connect code=${connected.code}`)

  const status = await waitForState(warp, "connected", timeoutMs)
  steps.push(`status after connect=${status.state}`)
  log(`[warp] status after connect=${status.state}`)
  return status
}

let pending: Promise<WarpCycleOutcome> | undefined

export function rotateWarpEgress(options: WarpRotationOptions = {}): Promise<WarpCycleOutcome> {
  return (pending ??= rotateOnce(options).finally(() => {
    pending = undefined
  }))
}

async function rotateOnce(options: WarpRotationOptions): Promise<WarpCycleOutcome> {
  const warp = findWarp()
  const log = options.log ?? defaultLog
  if (!warp) {
    log("[warp] rotation skipped: warp-cli not installed")
    return { status: "skipped", reason: "warp-cli not installed" }
  }

  const steps: string[] = []
  const step = (line: string) => {
    steps.push(line)
    log(`[warp] ${line}`)
  }
  const connectTimeout = options.connectTimeoutMs ?? CONNECT_TIMEOUT_MS
  const probeTimeout = options.probeTimeoutMs ?? PROBE_TIMEOUT_MS

  let ipBefore: string | null = null
  let lastStep = "prepare"

  const before = await readStatus(warp)
  if (before.state !== "connected" && before.state !== "disconnected") {
    return { status: "failed", step: "status", error: "WARP state is uncertain", steps }
  }
  try {
    // Measure only after WARP is up. If it was disconnected, the "before"
    // address would be the raw ISP address and a successful WARP connect would
    // look like a rotation even though no identity changed.
    const initial = await ensureConnected(warp, log, steps, connectTimeout)
    step(`initial status=${initial.state}`)
    if (initial.state !== "connected") {
      return {
        status: "failed",
        step: "connect",
        error: `WARP did not reach Connected (status: ${initial.state})`,
        steps,
      }
    }

    ipBefore = await probeEgressIp(8_000)
    step(`ip_before=${ipBefore ?? "unknown"}`)

    // Disconnect fully. `warp-cli` accepts commands while the tunnel is still
    // tearing down, and deleting a registration before the daemon notices is
    // exactly how the old code produced "Old registration is still around".
    lastStep = "disconnect"
    await runWarp(warp, ["disconnect"], 15_000)
    const down = await waitForState(warp, "disconnected", 15_000)
    step(`disconnected status=${down.state}`)

    lastStep = "registration"
    const show = await runWarp(warp, ["registration", "show"], STATUS_TIMEOUT_MS)
    const freeAccount = /Account type:\s*Free/i.test(`${show.stdout}\n${show.stderr}`)
    let registrationRotated = false

    if (!freeAccount) {
      // Deleting a Zero Trust registration would remove the user's
      // organization binding. Rotate tunnel keys instead and leave the
      // registration untouched.
      step("registration keep: account is not a free consumer registration")
    } else {
      for (let attempt = 1; attempt <= 3; attempt++) {
        const deleted = await runWarp(warp, ["registration", "delete"], 20_000)
        step(
          `registration delete attempt=${attempt} code=${deleted.code} out=${oneLine(deleted.stdout || deleted.stderr)}`,
        )
        if (await registrationMissing(warp)) {
          registrationRotated = true
          break
        }
        await sleep(1_000)
      }

      if (registrationRotated) {
        const created = await runWarp(warp, ["registration", "new"], 35_000)
        step(`registration new code=${created.code} out=${oneLine(created.stdout || created.stderr)}`)
        if (created.code !== 0 && !/already/i.test(`${created.stdout}\n${created.stderr}`)) {
          registrationRotated = false
        }
      }
    }

    if (!registrationRotated) {
      lastStep = "rotate-keys"
      const rotated = await runWarp(warp, ["tunnel", "rotate-keys"], 20_000)
      step(`rotate-keys code=${rotated.code} out=${oneLine(rotated.stdout || rotated.stderr)}`)
      if (rotated.code !== 0) {
        // The delete may have succeeded while `registration new` failed. Do
        // not return with WARP down: recreate a registration, then reconnect
        // below. The egress probe still decides whether the identity moved.
        step("rotate-keys failed; attempting registration recovery")
        if (await registrationMissing(warp)) {
          const recovered = await runWarp(warp, ["registration", "new"], 35_000)
          step(`registration recovery code=${recovered.code} out=${oneLine(recovered.stdout || recovered.stderr)}`)
        }
      }
    }

    lastStep = "connect"
    const connected = await runWarp(warp, ["connect"], 20_000)
    step(`connect code=${connected.code} out=${oneLine(connected.stdout || connected.stderr)}`)
    let up = await waitForState(warp, "connected", connectTimeout)

    if (up.state !== "connected") {
      // One bounded retry. A protocol handshake can lose the first attempt
      // without leaving the daemon in a bad state.
      await runWarp(warp, ["disconnect"], 10_000)
      await runWarp(warp, ["connect"], 20_000)
      up = await waitForState(warp, "connected", connectTimeout)
      step(`retry status=${up.state}`)
    }

    if (up.state !== "connected") {
      return {
        status: "failed",
        step: "connect",
        error: `WARP status is ${up.state} after reconnect`,
        ip_before: ipBefore,
        steps,
      }
    }

    // The tunnel reports Connected before the egress route always settles.
    let ipAfter: string | null = null
    const deadline = Date.now() + probeTimeout
    while (Date.now() < deadline) {
      ipAfter = await probeEgressIp(6_000)
      if (ipAfter) break
      await sleep(1_500)
    }
    step(`ip_after=${ipAfter ?? "unknown"}`)

    if (!ipAfter) return { status: "unverified", ip_before: ipBefore, ip_after: null, steps }
    if (!ipBefore) return { status: "unverified", ip_before: null, ip_after: ipAfter, steps }
    if (ipBefore === ipAfter) {
      return { status: "same_ip", ip: ipAfter, ip_before: ipBefore, ip_after: ipAfter, steps }
    }
    return { status: "rotated", ip_before: ipBefore, ip_after: ipAfter, steps }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    return { status: "failed", step: lastStep, error: message, ip_before: ipBefore, steps }
  } finally {
    const current = await readStatus(warp)
    if (before.state === "disconnected" || current.state !== before.state) {
      await runWarp(warp, [before.state === "connected" ? "connect" : "disconnect"], 15_000)
      const restored = await waitForState(warp, before.state, 15_000)
      if (restored.state !== before.state) {
        return { status: "failed", step: "restore", error: `Could not restore WARP to ${before.state}`, steps }
      }
    }
  }
}

async function startService() {
  const shell = path.join(process.env.SystemRoot ?? "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
  const script = [
    "$ErrorActionPreference='Stop'",
    "$svc=Get-Service CloudflareWARP",
    "if ($svc.Status -eq 'Stopped') {",
    "  $p=Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\\sc.exe') -ArgumentList 'start CloudflareWARP' -Verb RunAs -Wait -PassThru -WindowStyle Hidden",
    "  if ($p.ExitCode -notin 0,1056) { throw 'Service start failed' }",
    "}",
    "$svc.WaitForStatus('Running',[TimeSpan]::FromSeconds(20))",
  ].join("\n")
  await new Promise<void>((resolve, reject) => {
    execFile(shell, ["-NoProfile", "-NonInteractive", "-Command", script], { windowsHide: true, timeout: 90000 }, (err) => {
      if (err) reject(new Error("Could not start Cloudflare WARP. Approve the Windows service prompt or start CloudflareWARP manually."))
      else resolve()
    })
  })
}

async function openTunnel() {
  const warp = findWarp()
  if (!warp) throw new Error("Cloudflare WARP is not installed")
  let status = await readStatus(warp)
  let started = false
  if (status.state === "unknown" && process.platform === "win32" && /daemon|service|os error 2/i.test(status.raw)) {
    await startService()
    started = true
    for (let i = 0; i < 20 && status.state === "unknown"; i++) {
      await sleep(500)
      status = await readStatus(warp)
    }
  }
  if (status.state === "unknown") throw new Error("Cannot read WARP status: " + status.raw)
  const owned = started || status.state === "disconnected"
  async function close() {
    if (!owned) return
    await runWarp(warp!, ["disconnect"])
    const down = await waitForState(warp!, "disconnected", 15000)
    if (down.state !== "disconnected") throw new Error("WARP did not disconnect: " + down.raw)
    defaultLog("[warp] disconnected")
  }
  try {
    if (status.state === "disconnected") {
      const result = await runWarp(warp, ["connect"])
      if (result.code) throw new Error("WARP connect failed: " + oneLine(result.stderr || result.stdout))
    }
    const up = await waitForState(warp, "connected", CONNECT_TIMEOUT_MS)
    if (up.state !== "connected") throw new Error("WARP is unavailable: " + up.raw)
    defaultLog("[warp] connected")
    return close
  } catch (error) {
    await close()
    throw error
  }
}

// Serialize transitions only. Concurrent streams share the same tunnel.
export function tunnelPool(open: () => Promise<() => Promise<void>>) {
  let queue = Promise.resolve()
  let users = 0
  let close: (() => Promise<void>) | undefined
  function serialize<T>(work: () => Promise<T>) {
    const result = queue.then(work)
    queue = result.then(() => {}, () => {})
    return result
  }
  return () => serialize(async () => {
    close ??= await open()
    users++
    let released = false
    return () => serialize(async () => {
      if (released) return
      released = true
      if (--users) return
      const end = close
      close = undefined
      await end?.()
    })
  })
}

const acquire = tunnelPool(openTunnel)

export async function streamWithTunnel(
  lease: typeof acquire,
  send: () => Promise<Response>,
  signal?: AbortSignal,
) {
  signal?.throwIfAborted()
  const release = await lease()
  try {
    signal?.throwIfAborted()
    const response = await send()
    if (!response.body || !response.ok) {
      if (response.body) {
        const bytes = await response.arrayBuffer()
        await release()
        return new Response(bytes, response)
      }
      await release()
      return response
    }
    const bridge = new TransformStream<Uint8Array, Uint8Array>()
    const wrapped = new Response(bridge.readable, response)
    const finish = () => release().catch((error) => {
      defaultLog("[warp] " + String(error))
      console.warn(error)
    })
    void response.body.pipeTo(bridge.writable, { signal }).then(finish, finish)
    return wrapped
  } catch (error) {
    await release()
    throw error
  }
}

// Windows can still be switching DNS servers after WARP reports Connected.
// Only retry resolver failures for the original host, never HTTP or stream errors.
export async function withReadyDns(
  host: string,
  send: () => Promise<Response>,
  replayable: boolean,
  signal?: AbortSignal,
) {
  for (let attempt = 0; ; attempt++) {
    signal?.throwIfAborted()
    let sending = false
    try {
      await lookup(host)
      signal?.throwIfAborted()
      sending = true
      return await send()
    } catch (error) {
      const e = error as NodeJS.ErrnoException & { hostname?: string; cause?: NodeJS.ErrnoException & { hostname?: string } }
      const reason = e?.cause ?? e
      if (
        attempt >= 2 ||
        (sending && !replayable) ||
        !["ENOTFOUND", "EAI_AGAIN"].includes(reason?.code ?? "") ||
        (reason.hostname ? reason.hostname !== host : reason.message !== "getaddrinfo " + reason.code + " " + host)
      ) throw error
      defaultLog("[warp] DNS unavailable for " + host + ", retrying inside tunnel")
      await delay(500 * (attempt + 1), undefined, { signal })
    }
  }
}

export function warpRequest(send: () => Promise<Response>, signal?: AbortSignal) {
  return streamWithTunnel(acquire, send, signal)
}
