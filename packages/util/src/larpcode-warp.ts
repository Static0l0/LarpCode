import { lookup } from "node:dns/promises"
import { setTimeout as delay } from "node:timers/promises"
import { execFile } from "node:child_process"
import { appendFileSync, mkdirSync } from "node:fs"
import { homedir } from "node:os"
import path from "node:path"
import { findWarp } from "./larpcode-dependencies.js"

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

export async function rotateWarpEgress(options: WarpRotationOptions = {}): Promise<WarpCycleOutcome> {
  const steps: string[] = []
  try {
    const release = await acquire()
    try {
      steps.push("WARP connected, existing registration preserved")
      options.log?.("[warp] " + steps[0])
    } finally {
      await release()
    }
    return { status: "unverified", ip_before: null, ip_after: null, steps }
  } catch (error) {
    return { status: "failed", step: "connection", error: String(error), steps }
  }
}
