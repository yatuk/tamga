"use client";

import { useEffect, useState } from "react";
import NextLink from "next/link";
import { useSearchParams } from "next/navigation";
import { Button, InlineNotification, SkeletonText } from "@carbon/react";
import { AuthFrame, NoAccounts } from "@/components/console/auth";
import { COMPANY_SIGN_IN, personName } from "@/components/console/session";
import { loadCompanySession, loginAddress, useCompanySession } from "@/hooks/useCompanySession";
import { accountInHash, returnPath, SESSION_END_WORDS, signInErrorWords } from "@/lib/session";

/**
 * The sign-in page: the one way in the proxy offers, or that there is none.
 * A refused sign-in comes back here with the reason in the address.
 */
export function SignIn() {
  const session = useCompanySession();
  const params = useSearchParams();
  const to = returnPath(params.get("return_to"));
  const [asked, setAsked] = useState(false);
  // The account a refusal is about is in the fragment, which no server sees.
  const [account, setAccount] = useState("");

  useEffect(() => {
    setAccount(accountInHash(window.location.hash));
    void loadCompanySession().finally(() => setAsked(true));
  }, []);

  if (session.status === "off") {
    return (
      <NoAccounts title="Sign in">
        There is nothing to sign in to here. The console is open and reads the proxy with the admin key from Settings.
      </NoAccounts>
    );
  }
  if (session.status === "unknown") {
    return (
      <AuthFrame>
        <h1>Sign in</h1>
        {asked ? (
          <>
            <p className="t-lede">The proxy did not answer, so this page cannot tell how to sign in. Check that it is running.</p>
            <Button kind="primary" size="lg" style={{ marginTop: "2rem" }} onClick={() => void loadCompanySession()}>
              Try again
            </Button>
          </>
        ) : (
          <div role="status" aria-label="Loading">
            <SkeletonText paragraph lineCount={2} />
          </div>
        )}
      </AuthFrame>
    );
  }
  if (session.status === "signed-in") {
    return (
      <AuthFrame>
        <h1>Sign in</h1>
        <p className="t-lede">You are signed in as {personName(session.user)}.</p>
        <Button as={NextLink} href={to} kind="primary" size="lg" style={{ marginTop: "2rem" }}>
          Open the console
        </Button>
      </AuthFrame>
    );
  }

  const code = params.get("error");
  const refused = signInErrorWords(code);
  const words = refused ?? (session.status === "ended" ? SESSION_END_WORDS[session.why] : null);
  const shown = code === "account_not_assigned" ? account : "";
  return (
    <AuthFrame>
      <h1>Sign in</h1>
      {words ? (
        <InlineNotification
          kind={refused ? "error" : "info"}
          lowContrast
          hideCloseButton
          title={words.title}
          subtitle={shown ? `${words.detail} ${shown}` : words.detail.replace(/:$/, ".")}
          style={{ marginTop: "1.5rem", maxWidth: "none" }}
        />
      ) : (
        <p className="t-lede">Use the account you use for your other work systems.</p>
      )}
      <Button href={loginAddress(to)} kind="primary" size="lg" style={{ marginTop: "2rem" }}>
        {COMPANY_SIGN_IN}
      </Button>
      <p className="t-footnote">
        With an admin key you need no account: <NextLink href="/dashboard/settings">enter it under Settings</NextLink>.
      </p>
    </AuthFrame>
  );
}
