import { Suspense } from "react";
import { SignIn } from "./sign-in";

// Sign-in with the company account, when the proxy has it switched on. The
// proxy issues no session for a Clerk account, so Clerk's form is not shown
// here: signing in to it opened nothing.
export default function SignInPage() {
  return (
    // The reason of a refused sign-in is in the address, which suspends during prerender.
    <Suspense>
      <SignIn />
    </Suspense>
  );
}
