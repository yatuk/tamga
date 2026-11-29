"use client";

import { useEffect, useState, useSyncExternalStore } from "react";
import { useAdminKey } from "@/hooks/useAdminKey";
import { loadCompanySession, useCompanySession, useLoadCompanySession } from "@/hooks/useCompanySession";
import { useHealth } from "@/hooks/useHealth";
import { expectsCompanySignIn, isSessionCredential } from "@/lib/session";

const noop = () => () => {};
/** How long the page waits for word of the session before it is shown without. */
const WAIT_MS = 6_000;

/**
 * Keeps the company session up to date for the whole console. Returns true
 * while nothing can be said yet: this deployment has company sign-in, there
 * is no key, and the proxy has not said who is signed in. Asking for a key in
 * that moment would be wrong.
 */
export function useShellSession(up: boolean | undefined): boolean {
  const session = useCompanySession();
  const [credential] = useAdminKey();
  const { detailState } = useHealth();
  const expected = useSyncExternalStore(noop, expectsCompanySignIn, () => false);
  const [waited, setWaited] = useState(false);
  useLoadCompanySession(up);

  // The health check is answered without a credential too, so a session that
  // has ended shows there as detail held back, and not as a refusal.
  const heldBack = isSessionCredential(credential) && detailState === "rejected";
  useEffect(() => {
    if (heldBack) void loadCompanySession();
  }, [heldBack]);

  useEffect(() => {
    const timer = setTimeout(() => setWaited(true), WAIT_MS);
    return () => clearTimeout(timer);
  }, []);

  return expected && !credential && session.status === "unknown" && up !== false && !waited;
}
