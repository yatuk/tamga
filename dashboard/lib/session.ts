/**
 * The company session: who is signed in to the proxy through the company's
 * identity provider, when the proxy has that switched on.
 *
 * The session itself is a cookie the proxy sets and no script can read. What
 * is kept here is what the proxy says about it, in memory only. Loading it is
 * hooks/useCompanySession.ts; this file has no requests, so that the request
 * code can use it.
 */

export interface SessionUser {
  id: string;
  email?: string;
  name?: string;
  role: string;
}

export type SessionState =
  /** The proxy has not answered yet. */
  | { status: "unknown" }
  /** The proxy has no company sign-in. */
  | { status: "off" }
  | { status: "signed-out" }
  | { status: "signed-in"; user: SessionUser }
  /** A session there was, and why it is over. */
  | { status: "ended"; why: SessionEnd };

/** "unassigned": the account has no role any more. */
export type SessionEnd = "expired" | "revoked" | "unassigned";

/**
 * Goes with the session cookie on every request. The proxy does not read the
 * cookie without it: a form or a link of another site cannot send it.
 */
export const SESSION_HEADER = "X-Tamga-Session";

/** Where a browser goes to sign in. */
export const LOGIN_PATH = "/api/v1/auth/oidc/login";

/*
 * Every call takes the credential it is made with as one string, an admin
 * key. For a session that string only says that there is one, and whose, so
 * that answers for one person are never shown to another. It starts with a
 * line break, which no key can hold and no header can carry.
 */
const PREFIX = "\nsession:";

export const sessionCredential = (userId: string) => PREFIX + userId;

export const isSessionCredential = (credential?: string) => !!credential && credential.startsWith(PREFIX);

/** Whether a request carries the session header. */
export const sendsSession = (headers?: HeadersInit) => new Headers(headers).has(SESSION_HEADER);

let state: SessionState = { status: "unknown" };
const listeners = new Set<() => void>();

export const readSession = () => state;

const UNKNOWN: SessionState = { status: "unknown" };
/** The server, and the page while React hydrates, know of no session. */
export const readSessionOnServer = () => UNKNOWN;

export function subscribeSession(onChange: () => void) {
  listeners.add(onChange);
  return () => {
    listeners.delete(onChange);
  };
}

export function setSession(next: SessionState) {
  if (JSON.stringify(next) === JSON.stringify(state)) return;
  state = next;
  listeners.forEach((l) => l());
}

/**
 * What an answer to a request made with the session says about it. Called by
 * everything that makes one, so a session that ran out is noticed wherever
 * that happens first.
 */
export function noteSessionAnswer(status: number, code: unknown) {
  if (state.status !== "signed-in") return;
  if (status === 401) setSession({ status: "ended", why: code === "session_revoked" ? "revoked" : "expired" });
  else if (status === 403 && code === "account_not_assigned") setSession({ status: "ended", why: "unassigned" });
}

/** The proxy has answered once that company sign-in is on: not a secret, and not a session. */
const HINT = "tamga_company_sign_in";

export function expectsCompanySignIn(): boolean {
  try {
    return window.localStorage.getItem(HINT) === "1";
  } catch {
    return false;
  }
}

export function rememberCompanySignIn(on: boolean) {
  try {
    if (on) window.localStorage.setItem(HINT, "1");
    else window.localStorage.removeItem(HINT);
  } catch {
    /* storage disabled: the console asks again next time */
  }
}

export const SESSION_END_WORDS: Record<SessionEnd, { title: string; detail: string }> = {
  expired: { title: "Your session has expired.", detail: "Sign in again to go on." },
  revoked: { title: "Your session has ended.", detail: "Your role changed, or your account was signed out. Sign in again to go on." },
  unassigned: {
    title: "Your account no longer has a role.",
    detail: "An admin can assign one under Team. Sign in again once it is.",
  },
};

/** Why the sign-in page is shown, as the proxy names it in ?error=. */
const SIGN_IN_ERRORS: Record<string, { title: string; detail: string }> = {
  idp_unavailable: {
    title: "The company sign-in service is not answering.",
    detail: "Nothing is wrong with your account. Try again in a few minutes, and tell your IT team if it goes on.",
  },
  sign_in_expired: {
    title: "This sign-in took too long or was already used.",
    detail: "Start again. A sign-in has to be finished within 10 minutes, in the browser it was started in.",
  },
  sign_in_refused: {
    title: "The sign-in was not completed.",
    detail: "The company sign-in service refused it, or its answer could not be verified. The proxy's log has the reason.",
  },
  email_domain_not_allowed: {
    title: "This account's e-mail address is not allowed here.",
    detail: "The proxy accepts certain e-mail domains only. Sign in with your company account.",
  },
  account_not_assigned: {
    title: "Your account has not been given access.",
    detail: "None of your groups has a role here. Ask an admin to add you to a group that does, or to assign a role to this account:",
  },
  sign_in_unavailable: {
    title: "The proxy could not complete the sign-in.",
    detail: "Try again. The proxy's log has the reason.",
  },
};

export function signInErrorWords(code: string | null): { title: string; detail: string } | null {
  if (!code) return null;
  return Object.hasOwn(SIGN_IN_ERRORS, code) ? SIGN_IN_ERRORS[code] : SIGN_IN_ERRORS.sign_in_refused;
}

/** The account id in the address of a refused sign-in, if it is one. Anyone can write an address. */
export function accountInHash(hash: string): string {
  const id = new URLSearchParams(hash.replace(/^#/, "")).get("account") ?? "";
  return /^oidc:[A-Za-z0-9_-]{43}$/.test(id) ? id : "";
}

/** A page of this console, or its first page: where a sign-in returns to. The proxy checks it again. */
export function returnPath(path: string | null | undefined): string {
  return path && /^\/dashboard(?:[/?][\x21-\x5b\x5d-\x7e]*)?$/.test(path) && !path.includes("//") ? path : "/dashboard";
}
