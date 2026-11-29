"use client";

import { useCallback, useSyncExternalStore } from "react";
import { adminKeySource, BUILT_IN_ADMIN_KEY, type AdminKeySource } from "@/lib/built-in-key";
import { readSession, readSessionOnServer, sessionCredential, subscribeSession } from "@/lib/session";

export const ADMIN_KEY_STORAGE = "tamga_admin_key";

const CHANGE_EVENT = "tamga:admin-key";

function subscribe(onChange: () => void) {
  window.addEventListener("storage", onChange);
  window.addEventListener(CHANGE_EVENT, onChange);
  return () => {
    window.removeEventListener("storage", onChange);
    window.removeEventListener(CHANGE_EVENT, onChange);
  };
}

function readStored(): string {
  try {
    return window.localStorage.getItem(ADMIN_KEY_STORAGE) || "";
  } catch {
    return "";
  }
}

/**
 * The credential used for the proxy management API: an admin key, or the mark
 * of a company session (see lib/session.ts).
 *
 * The key saved in this browser wins; without one, `fallback` and then, in
 * development only, the key built into the page apply. In a production build
 * there is no built-in key, so the console starts with none. Without any key
 * a signed-in person's session applies. Every component using the hook sees a
 * change immediately, including one made in another tab.
 */
export function useAdminKey(fallback?: string): [string, (key: string) => void] {
  // Empty on the server and during hydration, so markup matches; the stored
  // key arrives on the first client render after that.
  const stored = useSyncExternalStore(subscribe, readStored, () => "");
  const session = useSyncExternalStore(subscribeSession, readSession, readSessionOnServer);
  const adminKey =
    stored || fallback || BUILT_IN_ADMIN_KEY || (session.status === "signed-in" ? sessionCredential(session.user.id) : "");

  const setAdminKey = useCallback((key: string) => {
    try {
      if (key) window.localStorage.setItem(ADMIN_KEY_STORAGE, key);
      else window.localStorage.removeItem(ADMIN_KEY_STORAGE);
    } catch {
      /* storage disabled: the key cannot be remembered */
    }
    window.dispatchEvent(new Event(CHANGE_EVENT));
  }, []);

  return [adminKey, setAdminKey];
}

/**
 * Where the key in use comes from, and the way to drop the stored one.
 *
 * `builtIn` says whether this build has a key of its own to fall back on
 * (development only). `forget` removes the key stored in this browser; every
 * component using the key sees the change at once. The key is not returned.
 */
export function useAdminKeySource(): { source: AdminKeySource; builtIn: boolean; forget: () => void } {
  const stored = useSyncExternalStore(subscribe, readStored, () => "");
  const forget = useCallback(() => {
    try {
      window.localStorage.removeItem(ADMIN_KEY_STORAGE);
    } catch {
      /* storage disabled: there was nothing stored */
    }
    window.dispatchEvent(new Event(CHANGE_EVENT));
  }, []);
  return { source: adminKeySource(stored, BUILT_IN_ADMIN_KEY), builtIn: BUILT_IN_ADMIN_KEY !== "", forget };
}
