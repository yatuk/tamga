import { NoAccounts } from "@/components/console/auth";

// Accounts are the identity provider's, or there are none and the console
// reads the proxy with the key entered under Settings. The proxy issues no
// session for a Clerk account, so Clerk's form is not shown here.
export default function SignUpPage() {
  return (
    <NoAccounts title="Create an account">
      There are no accounts to create here. The console reads the proxy with your company account, where that is set up, or with the admin key from Settings.
    </NoAccounts>
  );
}
