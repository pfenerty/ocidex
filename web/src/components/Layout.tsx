import "./Layout.css";
import { A, useNavigate, useLocation } from "@solidjs/router";
import { createEffect, createSignal, lazy, onCleanup, onMount, Show, type ParentProps } from "solid-js";
import { Home, LayoutDashboard, Package, Layers, ShieldCheck, ArrowUpDown, ShieldAlert, Server, Database, Settings, LogOut, Search, Menu, X, User, Info, BookOpen, CircleHelp, Ellipsis } from "lucide-solid";
import ThemeToggle from "~/components/ThemeToggle";
import { BrandMark } from "~/components/BrandMark";
import CommandPalette, { openCommandPalette, isAppleShortcut } from "~/components/CommandPalette";
import { useAuth } from "~/context/auth";
import { roleEmphasis, type Emphasis } from "~/utils/emphasis";
import { API_BASE_URL, API_REFERENCE_URL } from "~/api/client";
import { DOCS_URL } from "~/utils/links";

// The dev rig's persona switcher, behind a dynamic import rather than a static
// one. `import.meta.env.DEV` is replaced by the literal `false` in a
// production build, so this collapses to `undefined` and Rollup drops the
// import() with it — a static import would have pulled the component and its
// stylesheet into the shipped bundle even though nothing renders them.
const PersonaSwitcher = import.meta.env.DEV
    ? lazy(() => import("~/components/dev/PersonaSwitcher"))
    : undefined;

/**
 * Which nav links the topbar accents, per role emphasis (ocidex-y0hg.9).
 *
 * The nav is *accented*, never reordered and never filtered: link positions
 * are muscle memory, and a nav that rearranges itself per persona costs more
 * than the emphasis is worth. Every link every caller is entitled to stays
 * exactly where it was; two of them get a marker saying "this is the one your
 * namespaces are about".
 */
const NAV_LEAD: Record<Exclude<Emphasis, "balanced">, readonly string[]> = {
    security: ["/vulnerabilities", "/clusters"],
    developer: ["/artifacts", "/admin/sources"],
};

export default function Layout(props: ParentProps) {
    const { user, refetch } = useAuth();
    const navigate = useNavigate();
    const location = useLocation();

    // `data-lead` rather than a class so the accent is one CSS rule and the
    // contract is readable from a snapshot; `undefined` rather than "false"
    // so the attribute is simply absent when there is nothing to accent.
    const emphasis = () => roleEmphasis(user()?.memberships);
    const lead = (href: string): "true" | undefined => {
        const e = emphasis();
        if (e === "balanced") return undefined;
        return NAV_LEAD[e].includes(href) ? "true" : undefined;
    };

    // Paths whose every request is authenticated: /admin's surfaces and the
    // /dashboard workspace, which is built entirely from /users/me/* endpoints
    // and would render five 401s to a signed-out visitor.
    //
    // /clusters is here for a sharper reason than convenience: its namespace
    // picker reads /users/me/namespaces, and a 401 anywhere makes the API client
    // hard-navigate to /login (see unwrap). Redirecting up front is the same
    // destination without the flash of a half-rendered page.
    const authedPaths = ["/admin", "/dashboard", "/clusters", "/approvals"];
    createEffect(() => {
        if (!user.loading && user() === undefined && authedPaths.some(p => location.pathname.startsWith(p))) {
            navigate("/login", { replace: true });
        }
    });

    // Below 768px the bar keeps only the mark, search and a menu button, and
    // this opens the same element into a drawer over the content: one set of
    // links, one footer, one place for a route to be added.
    const [drawerOpen, setDrawerOpen] = createSignal(false);
    const closeDrawer = () => setDrawerOpen(false);

    // The More menu: theme, About, API, Docs. Closes on navigation, Escape and
    // any click outside it.
    const [moreOpen, setMoreOpen] = createSignal(false);
    let moreRef: HTMLDivElement | undefined;

    // Any navigation closes it. Watching the path rather than putting an
    // onClick on each link also covers the browser Back button and the command
    // palette, both of which can move the page out from under an open drawer.
    createEffect(() => {
        void location.pathname;
        closeDrawer();
        setMoreOpen(false);
    });

    onMount(() => {
        const onKeyDown = (e: KeyboardEvent) => {
            if (e.key === "Escape") {
                closeDrawer();
                setMoreOpen(false);
            }
        };
        const onPointerDown = (e: PointerEvent) => {
            if (moreOpen() && moreRef !== undefined && !moreRef.contains(e.target as Node)) setMoreOpen(false);
        };
        window.addEventListener("keydown", onKeyDown);
        window.addEventListener("pointerdown", onPointerDown);
        onCleanup(() => {
            window.removeEventListener("keydown", onKeyDown);
            window.removeEventListener("pointerdown", onPointerDown);
        });
    });

    // Until /users/me answers, the shell does not know who is looking, and
    // guessing "signed out" painted Sign in and a short nav on every hard load,
    // then jumped ~70px when the session arrived. The public links do not
    // depend on the answer, so they show at once; the signed-in group after
    // them is laid out but invisible until then, and a refetch ("refreshing")
    // keeps the previous answer on screen.
    const settled = () => user.state === "ready" || user.state === "errored" || user.state === "refreshing";

    async function handleLogout() {
        await fetch(`${API_BASE_URL}/auth/logout`, { method: "POST", credentials: "include" });
        void refetch();
    }

    return (
        <>
        {/* Outside the /login branch on purpose: the shortcut is muscle memory
            or it is nothing, so it may not blink out on one route. */}
        <CommandPalette />
        {/* Outside the /login branch for the same reason the palette is, plus
            one of its own: with the rig no longer injecting an API key, the
            first thing a fresh :3200 shows is the signed-out state, and a
            switcher you cannot reach until you are signed in is no use. */}
        {PersonaSwitcher && <PersonaSwitcher />}
        <Show when={location.pathname !== "/login"} fallback={<>{props.children}</>}>
        <div class="layout">
            {/* Only ever visible under the drawer — see `.topbar-backdrop`. It
                catches the tap that closes the drawer and, more importantly,
                stops that tap from also activating whatever it landed on. */}
            <Show when={drawerOpen()}>
                <div class="topbar-backdrop" onClick={closeDrawer} />
            </Show>
            <header class="topbar" classList={{ "topbar-open": drawerOpen() }}>
                {/* Hidden above the breakpoint, where nothing is collapsed. */}
                <button
                    type="button"
                    class="topbar-drawer-toggle"
                    aria-label={drawerOpen() ? "Close navigation" : "Open navigation"}
                    aria-expanded={drawerOpen()}
                    onClick={() => setDrawerOpen((o) => !o)}
                >
                    {drawerOpen() ? <X size={18} /> : <Menu size={18} />}
                </button>
                <A href="/" end class="topbar-brand" aria-label="OCIDex home">
                    <BrandMark size={22} />
                    <div>
                        <h1 class="brand">ocidex</h1>
                        <p>Supply-chain catalog</p>
                    </div>
                </A>
                {/* The palette's own door. A shortcut nobody is told about is a
                    shortcut nobody uses. */}
                <button type="button" class="topbar-search" aria-label="Search" onClick={openCommandPalette}>
                    <Search size={14} />
                    <span>Search</span>
                    <kbd>{isAppleShortcut() ? "\u2318K" : "Ctrl K"}</kbd>
                </button>
                <nav aria-busy={!settled()}>
                    <span class="nav-group" aria-hidden="true">Catalog</span>
                    <A href="/" end aria-label="Home">
                        <Home size={16} />
                        <span>Home</span>
                    </A>
                    <A href="/artifacts" aria-label="Artifacts" data-lead={lead("/artifacts")}>
                        <Package size={16} />
                        <span>Artifacts</span>
                    </A>
                    <A href="/components" aria-label="Components">
                        <Layers size={16} />
                        <span>Components</span>
                    </A>
                    <A href="/licenses" aria-label="Licenses">
                        <ShieldCheck size={16} />
                        <span>Licenses</span>
                    </A>
                    <A href="/vulnerabilities" aria-label="Vulnerabilities" data-lead={lead("/vulnerabilities")}>
                        <ShieldAlert size={16} />
                        <span>Vulnerabilities</span>
                    </A>
                    <A href="/diff" aria-label="Compare">
                        <ArrowUpDown size={16} />
                        <span>Compare</span>
                    </A>
                    {/* Signed-in links come after every public one, in one
                        group that waits for the session, so the public links
                        can show at once without being pushed along when it
                        arrives. */}
                    <span class="nav-signed-in" classList={{ "nav-pending": !settled() }}>
                    <Show when={user()}>
                        <span class="nav-group" aria-hidden="true">Operate</span>
                        <A href="/dashboard" aria-label="Workspace">
                            <LayoutDashboard size={16} />
                            <span>Workspace</span>
                        </A>
                    </Show>
                    <Show when={user()}>
                        <A href="/clusters" aria-label="Clusters" data-lead={lead("/clusters")}>
                            <Server size={16} />
                            <span>Clusters</span>
                        </A>
                    </Show>
                    {/* Registries are managed on the Sources tab, which lives
                        under /admin for historical reasons only: creating one
                        is `authenticated` and editing one is `owner`, so a
                        namespace owner is allowed to manage registries and
                        simply had no route to the page. Admins keep reaching it
                        through Admin, where the rest of the tabs are. */}
                    <Show when={user() !== undefined && user()?.role !== "admin"}>
                        <A href="/admin/sources" aria-label="Sources" data-lead={lead("/admin/sources")}>
                            <Database size={16} />
                            <span>Sources</span>
                        </A>
                    </Show>
                    <Show when={user()?.role === "admin"}>
                        <A href="/admin" aria-label="Admin">
                            <Settings size={16} />
                            <span>Admin</span>
                        </A>
                    </Show>
                    </span>
                </nav>
                <div class="topbar-footer">
                    <div class="topbar-more" ref={moreRef}>
                        <button
                            type="button"
                            class="topbar-more-toggle"
                            aria-label="More"
                            aria-haspopup="true"
                            aria-expanded={moreOpen()}
                            onClick={() => setMoreOpen((o) => !o)}
                        >
                            <Ellipsis size={18} />
                        </button>
                        <div class="topbar-more-menu" classList={{ open: moreOpen() }}>
                        <ThemeToggle />
                        {/* Attribution for the bundled packages and the vulnerability
                            feeds, whose licenses ask for it where the data is shown
                            (ocidex-7hhp). */}
                        <A href="/about" class="topbar-about" aria-label="About and licenses">
                            <Info size={14} />
                            <span>About</span>
                        </A>
                        {/* The reference is served by the API, outside the SPA's
                            routes (ocidex-a0p4). rel="external" is what makes this a
                            page load: the router intercepts plain same-origin
                            anchors too, and would render its own 404. */}
                        <a href={API_REFERENCE_URL} rel="external" class="topbar-about" aria-label="API reference">
                            <BookOpen size={14} />
                            <span>API</span>
                        </a>
                        {/* The public docs site, a separate origin (ocidex-mxy0.10). */}
                        <a href={DOCS_URL} rel="external noopener" target="_blank" class="topbar-about" aria-label="Documentation">
                            <CircleHelp size={14} />
                            <span>Docs</span>
                        </a>
                        </div>
                    </div>
                    {/* Neither the sign-in label nor its icon names an issuer:
                        which ones exist is a deployment decision, and the login
                        page is what asks. */}
                    <Show when={settled()} fallback={<div class="topbar-auth-pending" aria-hidden="true" />}>
                    <Show when={user()} fallback={
                        <A href="/login" class="topbar-sign-in" aria-label="Sign in">
                            <User size={16} />
                            <span>Sign in</span>
                        </A>
                    }>
                        {(u) => (
                        <div class="topbar-user">
                            <div class="topbar-user-info">
                                <User size={14} class="topbar-user-icon" />
                                <span class="truncate">{u().displayName}</span>
                            </div>
                            <button
                                onClick={() => void handleLogout()}
                                class="topbar-logout-btn"
                                title="Sign out"
                                // `title` alone is a weak accessible name and a
                                // hover-only one. Every other icon-only control
                                // in the bar carries an aria-label for exactly
                                // this reason (ocidex-ag4q.49); this one was
                                // missed because its tooltip made it look named.
                                aria-label="Sign out"
                            >
                                <LogOut size={14} />
                            </button>
                        </div>
                        )}
                    </Show>
                    </Show>
                </div>
            </header>
            <main class="main-content">{props.children}</main>
        </div>
        </Show>
        </>
    );
}
