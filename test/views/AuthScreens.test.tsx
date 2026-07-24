// @vitest-environment jsdom
/**
 * Regression tests for the Google OAuth actions on the login and signup
 * screens. These tests mock the Better Auth browser client and verify the
 * user-facing gating and redirect contracts without contacting Google.
 */

import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { LoginScreen, SignupScreen } from "@/views/AuthScreens";

const mocks = vi.hoisted(() => ({
  signupEmail: vi.fn().mockResolvedValue({ error: null }),
  socialSignIn: vi.fn().mockResolvedValue({ error: null }),
  toastError: vi.fn(),
}));

vi.mock("@/lib/auth/client", () => ({
  authClient: {
    signIn: {
      email: vi.fn(),
      social: mocks.socialSignIn,
    },
    signUp: {
      email: mocks.signupEmail,
    },
  },
}));

vi.mock("@/components/ui/Toast", () => ({
  useToast: () => ({
    error: mocks.toastError,
    success: vi.fn(),
  }),
}));

vi.mock("next/navigation", () => ({
  useRouter: () => ({
    push: vi.fn(),
    refresh: vi.fn(),
  }),
}));

afterEach(() => {
  cleanup();
  mocks.signupEmail.mockClear();
  mocks.socialSignIn.mockClear();
  mocks.toastError.mockClear();
});

describe("Google OAuth auth actions", () => {
  it("renders a Google button on the login screen and uses the dashboard redirect", async () => {
    render(<LoginScreen />);

    fireEvent.click(
      screen.getByRole("button", { name: "Continue with Google" }),
    );

    await waitFor(() => {
      expect(mocks.socialSignIn).toHaveBeenCalledWith({
        callbackURL: "/dashboard",
        errorCallbackURL: "/login",
        newUserCallbackURL: "/onboarding",
        provider: "google",
      });
    });
  });

  it("requires legal acceptance before Google can create a signup account", async () => {
    render(<SignupScreen />);

    const googleButton = screen.getByRole("button", {
      name: "Sign up with Google",
    });
    expect(googleButton).toBeDisabled();

    fireEvent.click(
      screen.getByRole("checkbox", {
        name: "Accept the Terms of Service and Privacy Policy",
      }),
    );
    expect(googleButton).toBeEnabled();

    fireEvent.click(googleButton);

    await waitFor(() => {
      expect(mocks.socialSignIn).toHaveBeenCalledWith({
        callbackURL: "/dashboard",
        errorCallbackURL: "/signup",
        newUserCallbackURL: "/onboarding",
        provider: "google",
      });
    });
  });

  it("keeps the primary signup action clickable and explains incomplete input", async () => {
    render(<SignupScreen />);

    const signupButton = screen.getByRole("button", { name: "Sign up" });
    expect(signupButton).toBeEnabled();

    fireEvent.click(signupButton);

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Enter your email address.",
    );
    expect(mocks.signupEmail).not.toHaveBeenCalled();
  });

  it("submits the signup request once all required fields are complete", async () => {
    render(<SignupScreen />);

    fireEvent.change(screen.getByLabelText("Email"), {
      target: { value: "merchant@example.com" },
    });
    fireEvent.change(screen.getByLabelText("Password"), {
      target: { value: "secure-password" },
    });
    fireEvent.click(
      screen.getByRole("checkbox", {
        name: "Accept the Terms of Service and Privacy Policy",
      }),
    );
    fireEvent.click(screen.getByRole("button", { name: "Sign up" }));

    await waitFor(() => {
      expect(mocks.signupEmail).toHaveBeenCalledWith({
        email: "merchant@example.com",
        name: "merchant",
        password: "secure-password",
        privacyAccepted: true,
        termsAccepted: true,
      });
    });
  });
});
