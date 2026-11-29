import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { exportEndpoints } from "@/lib/api/endpoints/export";
import { ApiError, authHeaders, cookiesFor, fetchAPI, permissionDenied, sessionRefused } from "@/lib/api/fetch-core";
import { humanizeAuditKind, refusalFacts } from "@/lib/humanize";
import { openLiveStream } from "@/lib/api/live-stream";
import {
  accountInHash,
  isSessionCredential,
  noteSessionAnswer,
  readSession,
  returnPath,
  sessionCredential,
  setSession,
  signInErrorWords,
} from "@/lib/session";

const USER = { id: "oidc:" + "a".repeat(43), email: "ayse@example.invalid", role: "viewer" };
const session = sessionCredential(USER.id);

beforeEach(() => setSession({ status: "signed-in", user: USER }));
afterEach(() => {
  setSession({ status: "unknown" });
  vi.unstubAllGlobals();
});

function answer(status: number, body: unknown = {}) {
  const fetch = vi.fn(async (_url: string, _init?: RequestInit) => new Response(JSON.stringify(body), { status }));
  vi.stubGlobal("fetch", fetch);
  return fetch;
}

describe("the credential of a session", () => {
  it("is told from a key, differs per person and cannot be sent as a key", () => {
    expect(isSessionCredential(session)).toBe(true);
    expect(isSessionCredential("tamga_admin")).toBe(false);
    expect(isSessionCredential("")).toBe(false);
    expect(sessionCredential("a")).not.toBe(sessionCredential("b"));
    expect(() => new Headers({ "X-Tamga-Admin-Key": `${session}\nx` })).toThrow();
  });

  it("becomes the session header, and no key or account is sent", () => {
    expect(authHeaders(session)).toEqual({ "X-Tamga-Session": "1" });
    expect(authHeaders("key")).toEqual({ "X-Tamga-Admin-Key": "key" });
  });

  it("sends cookies with the session and not with a key", async () => {
    expect(cookiesFor(authHeaders(session))).toEqual({ credentials: "include" });
    expect(cookiesFor(authHeaders("key"))).toEqual({});
    const fetch = answer(200);
    await fetchAPI("/x", { headers: authHeaders(session) });
    expect(fetch.mock.calls[0][1]).toMatchObject({ credentials: "include" });
    await fetchAPI("/x", { headers: authHeaders("key") });
    expect(fetch.mock.calls[1][1]?.credentials).toBeUndefined();
  });

  it("goes with the calls that are not JSON too", async () => {
    const fetch = answer(200);
    await exportEndpoints.getEventsExport(session);
    await exportEndpoints.getMetricsText(session);
    await exportEndpoints.getOwaspPdfReport(session, "7d");
    const close = openLiveStream(session, { onEvent: () => {}, onStatus: () => {} });
    close();
    expect(fetch).toHaveBeenCalledTimes(4);
    for (const [url, init] of fetch.mock.calls) {
      expect(init?.credentials).toBe("include");
      expect(new Headers(init?.headers).get("X-Tamga-Session")).toBe("1");
      expect(new Headers(init?.headers).get("X-Tamga-Admin-Key")).toBeNull();
      expect(url).not.toContain("oidc:");
    }
  });
});

describe("a session that is over", () => {
  it.each([
    ["session_expired", "expired"],
    ["", "expired"],
    ["session_revoked", "revoked"],
  ])("is noticed on a 401 %s", async (code, why) => {
    answer(401, code ? { error: "x", code } : { error: "unauthorized" });
    const error = await fetchAPI("/x", { headers: authHeaders(session) }).catch((e: unknown) => e);
    expect(readSession()).toEqual({ status: "ended", why });
    expect(error).toMatchObject({ session: true });
    expect(sessionRefused(error)).not.toBeNull();
    expect((error as ApiError).message).not.toMatch(/key/i);
  });

  it("is noticed by an export and by the live feed", async () => {
    answer(401, { code: "session_expired" });
    await exportEndpoints.getEventsExport(session).catch(() => {});
    expect(readSession().status).toBe("ended");

    setSession({ status: "signed-in", user: USER });
    const onStatus = vi.fn();
    openLiveStream(session, { onEvent: () => {}, onStatus });
    await vi.waitFor(() => expect(readSession().status).toBe("ended"));
    expect(onStatus).toHaveBeenLastCalledWith("refused");
  });

  it("is noticed when the account lost its role", async () => {
    answer(403, { error: "x", code: "account_not_assigned", user_id: USER.id });
    await fetchAPI("/x", { headers: authHeaders(session) }).catch(() => {});
    expect(readSession()).toEqual({ status: "ended", why: "unassigned" });
  });

  it("is not one that lacks a permission, that comes from a wrong address, or that a key was refused in", async () => {
    answer(403, { error: "x", code: "permission_denied", required_permission: "users:manage" });
    const denied = await fetchAPI("/x", { headers: authHeaders(session) }).catch((e: unknown) => e);
    expect(permissionDenied(denied)?.refused).toBe("Your role cannot do this. The proxy asks for the users:manage permission.");
    answer(403, { error: "x", code: "session_origin" });
    const origin = await fetchAPI("/x", { headers: authHeaders(session) }).catch((e: unknown) => e);
    expect(sessionRefused(origin)?.detail).toContain("TAMGA_OIDC_CONSOLE_URL");
    answer(401, { error: "unauthorized" });
    const key = await fetchAPI("/x", { headers: authHeaders("key") }).catch((e: unknown) => e);
    expect((key as ApiError).message).toBe("Admin key is wrong or missing");
    expect(readSession().status).toBe("signed-in");
  });

  it("stays what it was: a second refusal does not change why", () => {
    noteSessionAnswer(401, "session_revoked");
    noteSessionAnswer(401, "session_expired");
    expect(readSession()).toEqual({ status: "ended", why: "revoked" });
  });
});

describe("the audit log", () => {
  it("has words for what company sign-in records", () => {
    for (const reason of [
      "session_origin",
      "oidc_state",
      "oidc_provider_error",
      "oidc_provider_unavailable",
      "oidc_code_refused",
      "oidc_token_refused",
    ]) {
      const [[, why]] = refusalFacts("auth.refused", { reason });
      expect(why).not.toBe(reason.replace(/_/g, " "));
    }
    expect(["auth.login", "auth.login.refused", "auth.logout"].map(humanizeAuditKind)).toEqual(["Signed in", "Sign-in refused", "Signed out"]);
  });
});

describe("what the address of the sign-in page says", () => {
  it("has plain words for every refusal, and for one it does not know", () => {
    for (const code of [
      "idp_unavailable",
      "sign_in_expired",
      "sign_in_refused",
      "email_domain_not_allowed",
      "account_not_assigned",
      "sign_in_unavailable",
    ]) {
      expect(signInErrorWords(code)?.title).toMatch(/\.$/);
    }
    expect(signInErrorWords("something-else")).toEqual(signInErrorWords("sign_in_refused"));
    expect(signInErrorWords("constructor")).toEqual(signInErrorWords("sign_in_refused"));
    expect(signInErrorWords(null)).toBeNull();
  });

  it("shows an account id and nothing else from the fragment", () => {
    expect(accountInHash(`#account=${encodeURIComponent(USER.id)}`)).toBe(USER.id);
    for (const hash of ["", "#account=", "#account=oidc:short", "#account=call+0000", `#account=${USER.id}%20and+more`]) {
      expect(accountInHash(hash)).toBe("");
    }
  });

  it("returns to pages of this console only", () => {
    for (const ok of ["/dashboard", "/dashboard/events?range=7d&q=a%20b", "/dashboard?x=1"]) expect(returnPath(ok)).toBe(ok);
    for (const no of [
      null,
      "",
      "/",
      "/sign-in",
      "/dashboardx",
      "//evil.example.invalid",
      "/\\evil.example.invalid",
      "https://evil.example.invalid/dashboard",
      "/dashboard//evil.example.invalid",
      "/dashboard/\\evil",
      "/dashboard/ x",
    ]) {
      expect(returnPath(no)).toBe("/dashboard");
    }
  });
});
