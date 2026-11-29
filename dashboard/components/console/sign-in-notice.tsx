"use client";

import { usePathname, useRouter } from "next/navigation";
import { ActionableNotification } from "@carbon/react";
import { useCompanySession } from "@/hooks/useCompanySession";

/**
 * In place of a page's data when there is neither a session nor a key. Returns
 * null when the deployment has no company sign-in: the caller asks for a key.
 */
export function useSignInNotice() {
  const session = useCompanySession();
  const router = useRouter();
  const path = usePathname();
  if (session.status !== "signed-out" && session.status !== "ended") return null;
  return (
    <ActionableNotification
      kind="info"
      lowContrast
      inline
      hideCloseButton
      role="status"
      title="You are not signed in."
      subtitle="Sign in with your company account, or add an admin key under Settings."
      actionButtonLabel="Sign in"
      onActionButtonClick={() => router.push(`/sign-in?return_to=${encodeURIComponent(path || "/dashboard")}`)}
      style={{ marginTop: "1.5rem", maxWidth: "none" }}
    />
  );
}
