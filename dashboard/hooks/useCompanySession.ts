"use client";

import { useEffect, useSyncExternalStore } from "react";
import { API_BASE, ApiError, authHeaders, fetchAPI } from "@/lib/api/fetch-core";
import type { components } from "@/lib/api-types.generated";
import {
  LOGIN_PATH,
  noteSessionAnswer,
  readSession,
  readSessionOnServer,
  rememberCompanySignIn,
  returnPath,
  sessionCredential,
  setSession,
  subscribeSession,
  type SessionState,
} from "@/lib/session";

type Schemas = components["schemas"];

/** The company session as the proxy last described it. Asks nothing: see useLoadCompanySession. */
export function useCompanySession(): SessionState {
  return useSyncExternalStore(subscribeSession, readSession, readSessionOnServer);
}

/** The address a browser goes to to sign in, returning to a page of this console. */
export const loginAddress = (returnTo?: string | null) =>
  `${API_BASE}${LOGIN_PATH}?return_to=${encodeURIComponent(returnPath(returnTo))}`;

let loading: Promise<void> | null = null;

/** Asks the proxy whether company sign-in is on and, if so, who is signed in. */
export function loadCompanySession(): Promise<void> {
  loading ??= ask().finally(() => {
    loading = null;
  });
  return loading;
}

async function ask() {
  try {
    const on = await fetchAPI<Schemas["CompanySignIn"]>("/api/v1/auth/oidc", { retry: 0 });
    rememberCompanySignIn(on.enabled === true);
    if (on.enabled !== true) return setSession({ status: "off" });
  } catch (e) {
    // A proxy from before company sign-in has no such route. No answer at all
    // says nothing either way.
    if (e instanceof ApiError && e.status >= 400 && e.status < 500) {
      rememberCompanySignIn(false);
      setSession({ status: "off" });
    }
    return;
  }
  try {
    const { user } = await fetchAPI<Schemas["Session"]>("/api/v1/auth/session", {
      headers: authHeaders(sessionCredential("")),
      retry: 0,
    });
    setSession({ status: "signed-in", user });
  } catch (e) {
    if (!(e instanceof ApiError) || e.status >= 500) return;
    // A session that was in use here has ended; otherwise there was none, or
    // a cookie that ran out, which is worth a word.
    noteSessionAnswer(e.status, e.code);
    if (readSession().status === "ended") return;
    if (e.code === "session_expired") setSession({ status: "ended", why: "expired" });
    else if (e.code === "session_revoked") setSession({ status: "ended", why: "revoked" });
    else if (e.code === "account_not_assigned") setSession({ status: "ended", why: "unassigned" });
    else setSession({ status: "signed-out" });
  }
}

/** Loads the session once, and again when `retryOn` changes while it is not known. */
export function useLoadCompanySession(retryOn?: unknown) {
  useEffect(() => {
    if (readSession().status === "unknown") void loadCompanySession();
  }, [retryOn]);
}

/**
 * Signs out here and, when it offers that, at the identity provider. Resolves
 * to the address to go to next; rejects when the proxy did not sign out.
 */
export async function signOut(): Promise<string> {
  try {
    const answer = await fetchAPI<{ ok?: boolean; end_session_url?: string }>("/api/v1/auth/logout", {
      method: "POST",
      headers: authHeaders(sessionCredential("")),
      retry: 0,
      // The proxy may have to ask the identity provider where to go.
      timeoutMs: 15_000,
    });
    setSession({ status: "signed-out" });
    const next = answer.end_session_url ?? "";
    return /^https?:\/\//.test(next) ? next : "/sign-in";
  } catch (e) {
    // Nobody is signed in any more.
    if (e instanceof ApiError && e.status === 401) return "/sign-in";
    throw e;
  }
}
