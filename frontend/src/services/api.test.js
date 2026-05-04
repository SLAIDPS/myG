import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

describe("api service", () => {
  beforeEach(() => {
    vi.resetModules()
  })

  afterEach(() => {
    vi.restoreAllMocks()
    vi.unstubAllGlobals()
  })

  it("uses same-origin API paths during local dev", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ token: "demo-token" }),
    })
    vi.stubGlobal("fetch", fetchMock)

    const { login } = await import("./api")
    await login({ identifier: "secops", password: "Security@12345!" })

    expect(fetchMock).toHaveBeenCalledTimes(1)
    expect(fetchMock.mock.calls[0][0]).toBe("/auth/login")
  })

  it("surfaces a helpful error when the API cannot be reached", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("Failed to fetch")))

    const { login } = await import("./api")

    await expect(login({ identifier: "secops", password: "wrong-password" })).rejects.toThrow(
      /Unable to reach the SLAID API/,
    )
  })
})
