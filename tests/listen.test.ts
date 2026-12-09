import { describe, expect, it } from "vitest";
import { listenHost } from "../server/listen";

describe("listenHost", () => {
  it("listens only on 127.0.0.1 in development", () => {
    expect(listenHost({})).toBe("127.0.0.1");
    expect(listenHost({ NODE_ENV: "development", HOST: "" })).toBe("127.0.0.1");
  });

  it("listens on all interfaces in production, where the platform routes traffic to the app", () => {
    expect(listenHost({ NODE_ENV: "production" })).toBe("0.0.0.0");
  });

  it("uses HOST when it is set", () => {
    expect(listenHost({ HOST: "0.0.0.0" })).toBe("0.0.0.0");
    expect(listenHost({ NODE_ENV: "production", HOST: "127.0.0.1" })).toBe("127.0.0.1");
  });
});
