import { For, Show } from "solid-js";
import { API_BASE_URL } from "~/api/client";
import { GitHubMark } from "~/components/icons/GitHubMark";
import { useAuthProviders } from "~/api/queries";
import { BrandMark } from "~/components/BrandMark";
import { Button } from "~/components/ui";
import "./Login.css";

/**
 * The sign-in buttons are drawn from the API rather than hardcoded, because the
 * set of issuers is a deployment decision: an installation may run GitHub, a
 * corporate OIDC issuer, both, or neither.
 *
 * The single-provider case has to look exactly like the hardcoded GitHub button
 * did — one full-width button, no chooser — since that is what almost every
 * installation still is.
 */
export default function Login() {
    const providers = useAuthProviders();

    return (
        <div class="login">
            <div class="login-card">
                {/* Lockup: the mark carries the brand, the wordmark is text colour
                    (ocidex-iz0r.3). */}
                <div class="login-lockup">
                    <BrandMark size={44} />
                    <div>
                        <h1 class="brand">ocidex</h1>
                        <p class="login-tagline">Supply-chain catalog</p>
                    </div>
                </div>

                <div class="login-rule" />

                {/* Sign-in */}
                <div class="login-signin">
                    <p class="login-prompt">Sign in to access the dashboard</p>
                    <Show
                        when={providers.data?.providers?.length}
                        fallback={
                            <p class="login-note">
                                {providers.isError
                                    ? "Sign-in is unavailable — could not reach the API."
                                    : providers.isPending
                                      ? "Loading sign-in options…"
                                      : "No sign-in method is configured on this deployment."}
                            </p>
                        }
                    >
                        <div class="login-providers">
                            <For each={providers.data?.providers}>
                                {(p) => (
                                    <Button
                                        as="a"
                                        href={`${API_BASE_URL}${p.loginPath}`}
                                        target="_self"
                                        variant={providers.data?.providers?.length === 1 ? "primary" : "secondary"}
                                    >
                                        {/* Only GitHub has a mark of its own. An
                                            operator's OIDC issuer is named, not
                                            branded. */}
                                        <Show when={p.name === "github"}>
                                            <GitHubMark />
                                        </Show>
                                        Continue with {p.displayName}
                                    </Button>
                                )}
                            </For>
                        </div>
                    </Show>
                </div>
            </div>
        </div>
    );
}
