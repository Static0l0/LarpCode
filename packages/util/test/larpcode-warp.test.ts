import { expect, test } from "bun:test"
import { streamWithTunnel, tunnelPool } from "../src/larpcode-warp.js"

function fixture() {
  const events: string[] = []
  const lease = tunnelPool(async () => {
    events.push("connect")
    return async () => { events.push("disconnect") }
  })
  return { events, lease }
}

test("startup is idle and simultaneous streams release the connection only after the last body", async () => {
  const { lease, events } = fixture()
  expect(events).toEqual([])
  let controller!: ReadableStreamDefaultController<Uint8Array>
  const stream = new ReadableStream<Uint8Array>({ start(c) { controller = c } })
  const [first, second] = await Promise.all([
    streamWithTunnel(lease, async () => new Response(stream)),
    streamWithTunnel(lease, async () => new Response("done")),
  ])
  expect(await second.text()).toBe("done")
  await Bun.sleep(10)
  expect(events).toEqual(["connect"])
  controller.enqueue(new TextEncoder().encode("end"))
  controller.close()
  expect(await first.text()).toBe("end")
  await Bun.sleep(10)
  expect(events).toEqual(["connect", "disconnect"])
})

test("cancel, abort, HTTP refusal and transport failure all release the tunnel", async () => {
  for (const mode of ["cancel", "abort", "refusal", "failure"]) {
    const { lease, events } = fixture()
    const abort = new AbortController()
    const result = streamWithTunnel(lease, async () => {
      if (mode === "failure") throw new Error("offline")
      if (mode === "refusal") return new Response("limit", { status: 429 })
      return new Response(new ReadableStream())
    }, abort.signal)
    if (mode === "failure") await expect(result).rejects.toThrow("offline")
    else {
      const response = await result
      if (mode === "abort") abort.abort()
      if (mode === "cancel") await response.body!.cancel()
      if (mode === "refusal") {
        expect(response.status).toBe(429)
        expect(await response.text()).toBe("limit")
      }
    }
    await Bun.sleep(20)
    expect(events).toEqual(["connect", "disconnect"])
  }
})

test("connection failure prevents sending and a subsequent request can retry", async () => {
  let attempts = 0
  const lease = tunnelPool(async () => {
    if (!attempts++) throw new Error("service unavailable")
    return async () => {}
  })
  let sent = 0
  const send = async () => { sent++; return new Response(null, { status: 204 }) }
  await expect(streamWithTunnel(lease, send)).rejects.toThrow("service unavailable")
  expect(sent).toBe(0)
  await streamWithTunnel(lease, send)
  expect(sent).toBe(1)
})
