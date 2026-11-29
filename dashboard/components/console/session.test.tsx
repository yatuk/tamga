import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { createElement, type ReactElement } from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { http, HttpResponse } from "msw";
import { sessionMock } from "@/__mocks__/handlers";
import { server } from "@/__mocks__/server";
import SettingsPage from "@/app/(dashboard)/dashboard/settings/page";
import { SignIn } from "@/app/sign-in/[[...sign-in]]/sign-in";
import { ADMIN_KEY_STORAGE, useAdminKey } from "@/hooks/useAdminKey";
import * as company from "@/hooks/useCompanySession";
import { expectsCompanySignIn, rememberCompanySignIn, sessionCredential, setSession } from "@/lib/session";
import { DataNotice } from "./page";
import { COMPANY_SIGN_IN } from "./session";
import { TamgaShell } from "./shell";

const USER = { id: "oidc:" + "a".repeat(43), email: "ayse@example.invalid", role: "viewer" };

const nav = vi.hoisted(() => ({ search: "", push: vi.fn() }));
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: nav.push, replace: vi.fn(), prefetch: vi.fn() }),
  usePathname: () => "/dashboard/events",
  useSearchParams: () => new URLSearchParams(nav.search),
}));

function show(node: ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(createElement(QueryClientProvider, { client: qc }, node));
  return userEvent.setup();
}

/** A page: which credential it would use, and what it says without one. */
function Page() {
  const [credential] = useAdminKey();
  return (
    <>
      <p data-testid="credential">{credential}</p>
      <DataNotice adminKey={credential} />
    </>
  );
}

beforeEach(() => {
  localStorage.clear();
  sessionMock.reset();
  nav.search = "";
  nav.push.mockClear();
  setSession({ status: "unknown" });
});
afterEach(() => {
  window.location.hash = "";
});

const login = (path: string) => `/api/v1/auth/oidc/login?return_to=${encodeURIComponent(path)}`;

describe("the sign-in page", () => {
  it("says there is nothing to sign in to when company sign-in is off", async () => {
    show(<SignIn />);
    expect(await screen.findByText(/There is nothing to sign in to here/)).toBeInTheDocument();
    expect(screen.queryByText(COMPANY_SIGN_IN)).toBeNull();
    expect(sessionMock.calls).toEqual([]);
  });

  it("says the same of a proxy that does not know company sign-in", async () => {
    server.use(http.get("/api/v1/auth/oidc", () => HttpResponse.json({ error: "not found" }, { status: 404 })));
    show(<SignIn />);
    expect(await screen.findByText(/There is nothing to sign in to here/)).toBeInTheDocument();
  });

  it("offers the company account, and returns to the page asked for", async () => {
    sessionMock.enabled = true;
    nav.search = "return_to=/dashboard/events";
    show(<SignIn />);
    const link = await screen.findByRole("link", { name: COMPANY_SIGN_IN });
    expect(link.getAttribute("href")).toContain(login("/dashboard/events"));
  });

  it("does not pass on another address", async () => {
    sessionMock.enabled = true;
    nav.search = "return_to=https%3A%2F%2Fevil.example.invalid%2Fdashboard";
    show(<SignIn />);
    expect((await screen.findByRole("link", { name: COMPANY_SIGN_IN })).getAttribute("href")).toContain(login("/dashboard"));
  });

  it.each([
    ["idp_unavailable", "The company sign-in service is not answering."],
    ["sign_in_expired", "This sign-in took too long or was already used."],
    ["sign_in_refused", "The sign-in was not completed."],
    ["email_domain_not_allowed", "This account's e-mail address is not allowed here."],
    ["account_not_assigned", "Your account has not been given access."],
  ])("says why a sign-in failed: %s", async (code, title) => {
    sessionMock.enabled = true;
    nav.search = `error=${code}`;
    show(<SignIn />);
    expect(await screen.findByText(title)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: COMPANY_SIGN_IN })).toBeInTheDocument();
  });

  it("names the account an admin has to assign, and no text put in its place", async () => {
    sessionMock.enabled = true;
    nav.search = "error=account_not_assigned";
    window.location.hash = `account=${encodeURIComponent(USER.id)}`;
    show(<SignIn />);
    expect(await screen.findByText(new RegExp(USER.id))).toBeInTheDocument();
  });

  it("says a session has expired", async () => {
    sessionMock.enabled = true;
    sessionMock.code = "session_expired";
    show(<SignIn />);
    expect(await screen.findByText("Your session has expired.")).toBeInTheDocument();
  });

  it("says who is signed in already", async () => {
    sessionMock.enabled = true;
    sessionMock.user = USER;
    show(<SignIn />);
    expect(await screen.findByText(`You are signed in as ${USER.email}.`)).toBeInTheDocument();
  });

  it("says the proxy did not answer, and asks again", async () => {
    server.use(http.get("/api/v1/auth/oidc", () => HttpResponse.error()));
    const user = show(<SignIn />);
    const again = await screen.findByRole("button", { name: "Try again" });
    server.resetHandlers();
    sessionMock.enabled = true;
    await user.click(again);
    expect(await screen.findByRole("link", { name: COMPANY_SIGN_IN })).toBeInTheDocument();
  });
});

describe("the console", () => {
  it("shows no trace of it when company sign-in is off", async () => {
    show(<TamgaShell><Page /></TamgaShell>);
    expect(await screen.findByText("No admin key in this browser.")).toBeInTheDocument();
    await waitFor(() => expect(expectsCompanySignIn()).toBe(false));
    expect(screen.queryByRole("button", { name: "Sign in" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Sign out" })).toBeNull();
  });

  it("works with the session, and says who is signed in", async () => {
    sessionMock.enabled = true;
    sessionMock.user = USER;
    show(<TamgaShell><Page /></TamgaShell>);
    expect(await screen.findByText(USER.email)).toBeInTheDocument();
    expect(screen.getByTestId("credential").textContent).toBe(sessionCredential(USER.id));
    expect(expectsCompanySignIn()).toBe(true);
  });

  it("uses an admin key before the session", async () => {
    localStorage.setItem(ADMIN_KEY_STORAGE, "test-key");
    sessionMock.enabled = true;
    sessionMock.user = USER;
    show(<TamgaShell><Page /></TamgaShell>);
    await waitFor(() => expect(sessionMock.calls).toContain("GET /api/v1/auth/session"));
    expect(screen.getByTestId("credential").textContent).toBe("test-key");
    expect(screen.queryByRole("button", { name: "Sign out" })).toBeNull();
  });

  it("offers sign-in to someone with neither", async () => {
    sessionMock.enabled = true;
    const user = show(<TamgaShell><Page /></TamgaShell>);
    expect(await screen.findByText("You are not signed in.")).toBeInTheDocument();
    expect(screen.queryByText("No admin key in this browser.")).toBeNull();
    await user.click(screen.getAllByRole("button", { name: "Sign in" }).at(-1)!);
    expect(nav.push).toHaveBeenCalledWith("/sign-in?return_to=%2Fdashboard%2Fevents");
  });

  it("does not ask for a key while it is not known who is signed in", async () => {
    rememberCompanySignIn(true);
    let answer = () => {};
    server.use(
      http.get("/api/v1/auth/oidc", async () => {
        await new Promise<void>((r) => (answer = r));
        return HttpResponse.json({ enabled: true });
      }),
    );
    sessionMock.user = USER;
    show(<TamgaShell><Page /></TamgaShell>);
    await screen.findByText("Proxy up");
    expect(screen.queryByTestId("credential")).toBeNull();
    answer();
    expect(await screen.findByTestId("credential")).toBeInTheDocument();
  });

  it("says when the session has ended, and stops using it", async () => {
    sessionMock.enabled = true;
    sessionMock.user = USER;
    show(<TamgaShell><Page /></TamgaShell>);
    await screen.findByText(USER.email);
    sessionMock.user = null;
    sessionMock.code = "session_revoked";
    await company.loadCompanySession();
    expect(await screen.findByText("Your session has ended.")).toBeInTheDocument();
    expect(screen.getByTestId("credential").textContent).toBe("");
  });
});

describe("signing out", () => {
  it("goes to the identity provider when it offers sign-out", async () => {
    sessionMock.user = USER;
    sessionMock.endSessionUrl = "https://login.example.invalid/logout?client_id=tamga";
    await expect(company.signOut()).resolves.toBe(sessionMock.endSessionUrl);
    expect(sessionMock.calls).toEqual(["POST /api/v1/auth/logout"]);
  });

  it("goes to the sign-in page otherwise, and for an address that is not one", async () => {
    sessionMock.user = USER;
    await expect(company.signOut()).resolves.toBe("/sign-in");
    sessionMock.endSessionUrl = "javascript:void(0)";
    await expect(company.signOut()).resolves.toBe("/sign-in");
    // The session was over already.
    sessionMock.user = null;
    await expect(company.signOut()).resolves.toBe("/sign-in");
  });

  it("is not claimed when the proxy did not do it", async () => {
    server.use(http.post("/api/v1/auth/logout", () => HttpResponse.json({ error: "store down" }, { status: 503 })));
    await expect(company.signOut()).rejects.toThrow("store down");
  });
});

describe("Settings with company sign-in", () => {
  it("says who is signed in, with what role, and never shows the session as a key", async () => {
    setSession({ status: "signed-in", user: USER });
    show(<SettingsPage />);
    expect(await screen.findByText(`Signed in as ${USER.email}`)).toBeInTheDocument();
    expect(screen.getByText("viewer")).toBeInTheDocument();
    expect(screen.getByLabelText("Admin key", { selector: "input" })).toHaveValue("");
    expect(screen.getByText("None in use")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save the key" })).toBeDisabled();
    expect(screen.queryByText("The admin key is in use, not your account.")).toBeNull();
  });

  it("says that a key takes the account's place", async () => {
    localStorage.setItem(ADMIN_KEY_STORAGE, "test-key");
    setSession({ status: "signed-in", user: USER });
    show(<SettingsPage />);
    expect(await screen.findByText("The admin key is in use, not your account.")).toBeInTheDocument();
  });

  it("has no such section when company sign-in is off", async () => {
    setSession({ status: "off" });
    show(<SettingsPage />);
    expect(await screen.findByLabelText("Admin key", { selector: "input" })).toBeInTheDocument();
    expect(screen.queryByText("Company sign-in")).toBeNull();
  });
});

describe("a refusal while signed in", () => {
  it("speaks of the person's role, not of a key", async () => {
    const { ApiError } = await import("@/lib/api/fetch-core");
    const error = new ApiError("x", 403, { code: "permission_denied", required_permission: "apikeys:read" }, true);
    show(<DataNotice adminKey={sessionCredential(USER.id)} failed error={error} what="API keys" />);
    expect(await screen.findByText("Your role cannot read API keys.")).toBeInTheDocument();
  });
});
