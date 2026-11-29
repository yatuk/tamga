"use client";

import { useState } from "react";
import { usePathname } from "next/navigation";
import { ActionableNotification, Button, HeaderGlobalAction, InlineNotification } from "@carbon/react";
import { Login, Logout } from "@carbon/icons-react";
import { useAdminKey, useAdminKeySource } from "@/hooks/useAdminKey";
import { loginAddress, signOut, useCompanySession } from "@/hooks/useCompanySession";
import { isSessionCredential, SESSION_END_WORDS, type SessionUser } from "@/lib/session";
import { toast } from "@/lib/toast";
import { Section } from "./page";

export const COMPANY_SIGN_IN = "Sign in with your company account";

/** The name a person goes by here: their address, their name, or the account's id. */
export const personName = (user: SessionUser) => user.email || user.name || user.id;

/** Leaves this console, for the identity provider or the sign-in page. */
export const leave = (address: string) => window.location.assign(address);

function useSignOut(): [boolean, () => void] {
  const [busy, setBusy] = useState(false);
  return [
    busy,
    () => {
      setBusy(true);
      signOut().then(leave, (e) => {
        setBusy(false);
        toast.error("Could not sign out", e instanceof Error ? e.message : undefined);
      });
    },
  ];
}

/** In the header: who is signed in, and the way out. Renders nothing without company sign-in. */
export function HeaderSession() {
  const session = useCompanySession();
  const [credential] = useAdminKey();
  const path = usePathname();
  const [busy, out] = useSignOut();
  if (session.status === "signed-in" && isSessionCredential(credential)) {
    return (
      <>
        <span className="t-shellstate t-shellwho">
          <span className="cds--visually-hidden">Signed in as </span>
          <span className="t-who">{personName(session.user)}</span>
        </span>
        <HeaderGlobalAction aria-label="Sign out" tooltipAlignment="end" onClick={busy ? undefined : out}>
          <Logout size={20} />
        </HeaderGlobalAction>
      </>
    );
  }
  if (!credential && (session.status === "signed-out" || session.status === "ended")) {
    return (
      <HeaderGlobalAction aria-label="Sign in" tooltipAlignment="end" onClick={() => leave(loginAddress(path))}>
        <Login size={20} />
      </HeaderGlobalAction>
    );
  }
  return null;
}

/** Above every page, once a session that was in use is over. */
export function SessionEndedNotice() {
  const session = useCompanySession();
  const [credential] = useAdminKey();
  const path = usePathname();
  if (session.status !== "ended" || credential) return null;
  const words = SESSION_END_WORDS[session.why];
  return (
    <ActionableNotification
      kind="info"
      lowContrast
      inline
      hideCloseButton
      role="status"
      title={words.title}
      subtitle={words.detail}
      actionButtonLabel="Sign in"
      onActionButtonClick={() => leave(loginAddress(path))}
      style={{ marginBottom: "1.5rem", maxWidth: "none" }}
    />
  );
}

/** Under Settings: who is signed in, and what it means beside an admin key. */
export function CompanySignInSection() {
  const session = useCompanySession();
  const { source } = useAdminKeySource();
  const [busy, out] = useSignOut();
  if (session.status === "unknown" || session.status === "off") return null;
  const user = session.status === "signed-in" ? session.user : null;
  return (
    <Section
      id="company-sign-in"
      title="Company sign-in"
      note={user ? `Signed in as ${personName(user)}` : "Not signed in"}
      style={{ maxWidth: "44rem", marginBottom: "2.5rem" }}
    >
      {user && source !== "none" ? (
        <InlineNotification
          kind="info"
          lowContrast
          hideCloseButton
          title="The admin key is in use, not your account."
          subtitle="A key in this browser is sent in place of the session, and what is done with it is recorded under the key. Forget the key to work under your own name."
          style={{ marginTop: "1rem", maxWidth: "none" }}
        />
      ) : null}
      {user ? (
        <>
          <dl className="t-facts">
            <div>
              <dt>Role</dt>
              <dd>{user.role}</dd>
            </div>
            <div>
              <dt>Account</dt>
              <dd className="t-data">{user.id}</dd>
            </div>
          </dl>
          <p className="t-footnote">Signing out ends your sessions in every browser.</p>
          <div className="t-buttons" style={{ marginTop: "0.75rem" }}>
            <Button kind="tertiary" size="md" onClick={out} disabled={busy}>
              {busy ? "Signing out" : "Sign out"}
            </Button>
          </div>
        </>
      ) : (
        <div className="t-buttons" style={{ marginTop: "1rem" }}>
          <Button kind="tertiary" size="md" href={loginAddress("/dashboard/settings")}>
            {COMPANY_SIGN_IN}
          </Button>
        </div>
      )}
    </Section>
  );
}
