import {
  ArrowLeft,
  BookOpen,
  Globe,
  HelpCircle,
  Lock,
  PlayCircle,
  Scale,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import { useEffect, useState } from 'react';

export type LegalSection = 'how-it-works' | 'how-to-use' | 'terms' | 'privacy' | 'faq';

interface LegalAndInfoPageProps {
  initialSection?: LegalSection;
  onBack?: () => void;
  backLabel?: string;
}

const SECTION_TABS: Array<{ id: LegalSection; label: string; icon: typeof BookOpen }> = [
  { id: 'how-it-works', label: 'How It Works', icon: BookOpen },
  { id: 'how-to-use', label: 'How to Use', icon: PlayCircle },
  { id: 'terms', label: 'Terms of Service', icon: Scale },
  { id: 'privacy', label: 'Privacy Policy', icon: Lock },
  { id: 'faq', label: 'Security & FAQ', icon: HelpCircle },
];

export function LegalAndInfoPage({
  initialSection = 'how-it-works',
  onBack,
  backLabel = 'Back',
}: LegalAndInfoPageProps) {
  const [section, setSection] = useState<LegalSection>(initialSection);

  useEffect(() => {
    setSection(initialSection);
  }, [initialSection]);

  return (
    <div className="space-y-6">
      <section className="bg-[#121722] border border-[#252E42] rounded-xl p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-4 pb-5 border-b border-[#252E42]">
          <div className="flex items-start gap-3">
            <ShieldCheck className="w-6 h-6 text-sky-400 shrink-0 mt-0.5" />
            <div>
              <h2 className="font-display text-xl sm:text-2xl font-bold text-slate-100 tracking-tight">
                Keystone Lua — Documentation, Legal &amp; Guide
              </h2>
              <p className="text-xs sm:text-sm text-slate-400 mt-1">
                Learn how Keystone Lua works, step-by-step usage instructions, global delivery speed
                architecture, Terms of Service, and Privacy Policy.
              </p>
            </div>
          </div>

          {onBack && (
            <button
              type="button"
              onClick={onBack}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-slate-100 bg-[#171D2B] border border-[#252E42] rounded-lg hover:border-slate-500 transition-colors whitespace-nowrap shrink-0"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              <span>{backLabel}</span>
            </button>
          )}
        </div>

        <nav
          aria-label="Documentation Sections"
          className="flex items-center gap-2 overflow-x-auto pb-1"
        >
          {SECTION_TABS.map((tab) => {
            const Icon = tab.icon;
            const active = section === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setSection(tab.id)}
                className={`inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold rounded-lg border transition-colors whitespace-nowrap shrink-0 ${
                  active
                    ? 'bg-[#171D2B] text-sky-400 border-sky-400/50'
                    : 'bg-[#0B0E14] text-slate-400 border-[#252E42] hover:text-slate-100 hover:border-slate-500'
                }`}
              >
                <Icon className="w-3.5 h-3.5 shrink-0" />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </nav>
      </section>

      {section === 'how-it-works' && (
        <article className="bg-[#121722] border border-[#252E42] rounded-xl p-6 sm:p-8 space-y-8 text-sm text-slate-300 leading-relaxed">
          <header className="space-y-2 pb-5 border-b border-[#252E42]">
            <p className="text-xs font-mono text-sky-400">Platform Architecture</p>
            <h3 className="font-display text-xl sm:text-2xl font-bold text-slate-100">
              How Keystone Lua Works
            </h3>
            <p className="text-slate-400">
              Keystone Lua is a high-speed Lua &amp; Luau script hosting, obfuscation, and
              hardware-bound licensing platform built around a layered loader pipeline:{' '}
              <span className="text-slate-100 font-medium">
                403 Endpoint &rarr; Obfuscated Bootstrap &rarr; Obfuscated Loader Wrapper &rarr;
                Full Obfuscated Script
              </span>
              .
            </p>
          </header>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-6 pb-6 border-b border-[#252E42]">
            <div className="space-y-2">
              <ShieldCheck className="w-5 h-5 text-sky-400" />
              <h4 className="font-semibold text-slate-100">1. Direct 403 Endpoint Shield</h4>
              <p className="text-xs text-slate-400 leading-relaxed">
                Every generated link detects desktop and mobile web browsers immediately and serves
                an HTTP 403 Unauthorized Endpoint page. Protected sub-routes loop back onto the 403
                page so source links cannot be scraped or previewed in browser tabs.
              </p>
            </div>
            <div className="space-y-2">
              <Zap className="w-5 h-5 text-amber-400" />
              <h4 className="font-semibold text-slate-100">2. Adaptive Lag-Free Obfuscation</h4>
              <p className="text-xs text-slate-400 leading-relaxed">
                Small scripts compile through Catph CustomVM, AZT Obfuscator, Mercury,
                Oxyfuscator, Cirus Obfuscator, Boronide, or IronBrew 2, medium scripts run on
                Catph&apos;s Fast VM profile, and huge scripts up to 40 MB compile into native Luau{' '}
                <code className="font-mono text-slate-200">buffer</code> streams with zero runtime
                stuttering.
              </p>
            </div>
            <div className="space-y-2">
              <Globe className="w-5 h-5 text-emerald-400" />
              <h4 className="font-semibold text-slate-100">3. Fast Global Edge Delivery</h4>
              <p className="text-xs text-slate-400 leading-relaxed">
                In-memory write-through indexes avoid slow synchronous disk blocking, while cached
                Brotli (<code className="font-mono text-slate-200">br</code>), Gzip, and{' '}
                <code className="font-mono text-slate-200">ETag</code> revalidation keep payload
                transfers fast from any country.
              </p>
            </div>
          </div>

          <section className="space-y-4">
            <h4 className="font-display text-base font-semibold text-slate-100">
              End-to-End Request Lifecycle
            </h4>
            <div className="divide-y divide-[#252E42] border-y border-[#252E42]">
              <div className="py-4 flex flex-col sm:flex-row sm:items-baseline gap-2 sm:gap-6">
                <span className="font-mono tabular-nums text-xs font-semibold text-sky-400 shrink-0 w-10">
                  01
                </span>
                <div>
                  <p className="font-medium text-slate-100">Upload &amp; Pre-Warm Compilation</p>
                  <p className="text-xs text-slate-400 mt-1">
                    When you upload or paste a script (up to 40 MB via automatic chunked upload),
                    the server immediately compiles and pre-warms both the obfuscated Lua payload
                    and compressed delivery buffers in memory and disk cache.
                  </p>
                </div>
              </div>
              <div className="py-4 flex flex-col sm:flex-row sm:items-baseline gap-2 sm:gap-6">
                <span className="font-mono tabular-nums text-xs font-semibold text-sky-400 shrink-0 w-10">
                  02
                </span>
                <div>
                  <p className="font-medium text-slate-100">Client Check &amp; Obfuscated Bootstrap</p>
                  <p className="text-xs text-slate-400 mt-1">
                    Incoming requests to{' '}
                    <code className="font-mono text-slate-200">/loader/V1/public/:id.lua</code> are
                    inspected in memory. Browser navigations receive HTTP 403 HTML; Lua clients
                    receive an obfuscated Bootstrap linking to the Stage 2 Loader Wrapper endpoint.
                  </p>
                </div>
              </div>
              <div className="py-4 flex flex-col sm:flex-row sm:items-baseline gap-2 sm:gap-6">
                <span className="font-mono tabular-nums text-xs font-semibold text-sky-400 shrink-0 w-10">
                  03
                </span>
                <div>
                  <p className="font-medium text-slate-100">
                    Loader Wrapper &amp; Hardware-Bound <code className="font-mono">script_key</code> Verification
                  </p>
                  <p className="text-xs text-slate-400 mt-1">
                    The Bootstrap fetches{' '}
                    <code className="font-mono text-slate-200">/loader/V1/wrapper/:id.lua</code>,
                    receiving an obfuscated Loader Wrapper compiled identically to the Bootstrap.
                    When key auth is enabled, <code className="font-mono text-slate-200">script_key</code>{' '}
                    and client HWID are verified before chaining to{' '}
                    <code className="font-mono text-slate-200">/loader/V1/protected/:id.lua</code>.
                  </p>
                </div>
              </div>
              <div className="py-4 flex flex-col sm:flex-row sm:items-baseline gap-2 sm:gap-6">
                <span className="font-mono tabular-nums text-xs font-semibold text-sky-400 shrink-0 w-10">
                  04
                </span>
                <div>
                  <p className="font-medium text-slate-100">
                    Compressed Wire Transfer &amp; Direct Execution
                  </p>
                  <p className="text-xs text-slate-400 mt-1">
                    Responses negotiate Brotli or Gzip compression automatically alongside{' '}
                    <code className="font-mono text-slate-200">ETag</code> headers, keeping mobile
                    and international load times minimal while executing cleanly in Luau.
                  </p>
                </div>
              </div>
            </div>
          </section>
        </article>
      )}

      {section === 'how-to-use' && (
        <article className="bg-[#121722] border border-[#252E42] rounded-xl p-6 sm:p-8 space-y-8 text-sm text-slate-300 leading-relaxed">
          <header className="space-y-2 pb-5 border-b border-[#252E42]">
            <p className="text-xs font-mono text-sky-400">Step-by-Step User Guide</p>
            <h3 className="font-display text-xl sm:text-2xl font-bold text-slate-100">
              How to Use Keystone Lua
            </h3>
            <p className="text-slate-400">
              Follow these steps whether you are a script developer hosting a protected release or
              a user running an authorized loadstring in Roblox.
            </p>
          </header>

          <section className="space-y-4">
            <h4 className="font-display text-base font-semibold text-slate-100">
              Part A — Hosting &amp; Protecting Your Script (Creators)
            </h4>
            <div className="divide-y divide-[#252E42] border-y border-[#252E42]">
              <div className="py-4 flex gap-4">
                <span className="font-mono tabular-nums text-xs font-semibold text-sky-400 w-8 shrink-0">
                  01
                </span>
                <div className="space-y-1">
                  <p className="font-medium text-slate-100">Sign In &amp; Open Create Loadstring</p>
                  <p className="text-xs text-slate-400">
                    Sign in with Google or Email &amp; Password. In the{' '}
                    <span className="text-slate-200">Create Loadstring</span> tab, enter a script
                    name and short description, then drop a{' '}
                    <code className="font-mono">.lua</code> /{' '}
                    <code className="font-mono">.luau</code> /{' '}
                    <code className="font-mono">.txt</code> file (up to 40 MB) or paste your source
                    code.
                  </p>
                </div>
              </div>
              <div className="py-4 flex gap-4">
                <span className="font-mono tabular-nums text-xs font-semibold text-sky-400 w-8 shrink-0">
                  02
                </span>
                <div className="space-y-1">
                  <p className="font-medium text-slate-100">
                    Choose Your Obfuscator &amp; Auth Mode
                  </p>
                  <p className="text-xs text-slate-400">
                    Select <span className="text-slate-200">Catph</span>,{' '}
                    <span className="text-slate-200">AZT Obfuscator</span>,{' '}
                    <span className="text-slate-200">Mercury</span>,{' '}
                    <span className="text-slate-200">Oxyfuscator</span>,{' '}
                    <span className="text-slate-200">Cirus Obfuscator</span>,{' '}
                    <span className="text-slate-200">Boronide</span>, or{' '}
                    <span className="text-slate-200">IronBrew 2</span>. Keep{' '}
                    <span className="text-slate-200">Require Lua Authentication Key</span>{' '}
                    checked if you want users to supply a valid <code className="font-mono">script_key</code>,
                    or uncheck it for a public loader. Click{' '}
                    <span className="text-slate-200">Generate Loadstring</span>.
                  </p>
                </div>
              </div>
              <div className="py-4 flex gap-4">
                <span className="font-mono tabular-nums text-xs font-semibold text-sky-400 w-8 shrink-0">
                  03
                </span>
                <div className="space-y-1">
                  <p className="font-medium text-slate-100">Issue License Keys in Auth Keys</p>
                  <p className="text-xs text-slate-400">
                    Open the <span className="text-slate-200">Auth Keys</span> tab to generate{' '}
                    <code className="font-mono">KSL-...</code> keys, scope them to one script or
                    all scripts, set optional expiration days, or reset bound HWIDs anytime.
                  </p>
                </div>
              </div>
              <div className="py-4 flex gap-4">
                <span className="font-mono tabular-nums text-xs font-semibold text-sky-400 w-8 shrink-0">
                  04
                </span>
                <div className="space-y-1">
                  <p className="font-medium text-slate-100">
                    Standalone File Obfuscation (Optional)
                  </p>
                  <p className="text-xs text-slate-400">
                    Need an offline <code className="font-mono">.lua</code> build instead of a
                    hosted link? Use the <span className="text-slate-200">Obfuscator</span> tab to
                    compile directly with Catph, AZT, Mercury, Oxyfuscator, Cirus Obfuscator,
                    Boronide, or IronBrew 2, download the compiled file, or send it straight to
                    hosting.
                  </p>
                </div>
              </div>
            </div>
          </section>

          <section className="space-y-4">
            <h4 className="font-display text-base font-semibold text-slate-100">
              Part B — Running a Loadstring in Your Executor
            </h4>
            <p className="text-xs text-slate-400">
              Always copy your loadstring from the <span className="text-slate-200">published public URL</span>{' '}
              (not a private <code className="font-mono">ais-dev-…</code> preview domain, which
              blocks external HTTP clients).
            </p>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
              <div className="space-y-2">
                <p className="text-xs font-semibold text-slate-200">
                  Protected Mode (With script_key)
                </p>
                <pre className="p-4 bg-[#0B0E14] border border-[#252E42] rounded-lg font-mono text-xs text-slate-200 overflow-x-auto">
                  {`script_key = "KSL-XXXXXX-XXXXXX-XXXXXX"\nloadstring(game:HttpGet("https://your-domain/loader/V1/public/ScriptId.lua"))()`}
                </pre>
              </div>
              <div className="space-y-2">
                <p className="text-xs font-semibold text-slate-200">Public Mode (No Key Required)</p>
                <pre className="p-4 bg-[#0B0E14] border border-[#252E42] rounded-lg font-mono text-xs text-slate-200 overflow-x-auto">
                  {`loadstring(game:HttpGet("https://your-domain/loader/V1/public/ScriptId.lua"))()`}
                </pre>
              </div>
            </div>
          </section>
        </article>
      )}

      {section === 'terms' && (
        <article className="bg-[#121722] border border-[#252E42] rounded-xl p-6 sm:p-8 space-y-6 text-sm text-slate-300 leading-relaxed">
          <header className="space-y-2 pb-4 border-b border-[#252E42]">
            <p className="text-xs font-mono text-sky-400">Legal Agreement · Effective 2026</p>
            <h3 className="font-display text-xl sm:text-2xl font-bold text-slate-100">
              Terms of Service
            </h3>
          </header>

          <section className="space-y-2">
            <h4 className="font-semibold text-slate-100">1. Acceptance of Terms</h4>
            <p className="text-slate-400">
              By creating an account, signing in, uploading Lua/Luau source code, issuing{' '}
              <code className="font-mono">script_key</code> credentials, or requesting any Keystone
              Lua loader endpoint, you agree to be bound by these Terms of Service. If you do not
              agree with any provision, discontinue use of the platform immediately.
            </p>
          </section>

          <section className="space-y-2">
            <h4 className="font-semibold text-slate-100">2. Script Ownership &amp; License</h4>
            <p className="text-slate-400">
              You retain 100% ownership and intellectual property rights over all Lua and Luau
              scripts you upload, paste, obfuscate, or host on Keystone Lua. You grant Keystone Lua
              a limited, revocable technical license solely to store, obfuscate, pre-compile,
              compress, and serve your script payloads according to your configured public or key
              authorization rules.
            </p>
          </section>

          <section className="space-y-2">
            <h4 className="font-semibold text-slate-100">3. Acceptable Use Policy</h4>
            <p className="text-slate-400">
              You agree not to use Keystone Lua to store, compile, obfuscate, or deliver:
            </p>
            <ul className="list-disc pl-5 space-y-1.5 text-slate-400">
              <li>
                Malware, credential harvesters, session/token stealers, spyware, ransomware, or
                destructive payloads targeting users or infrastructure.
              </li>
              <li>
                Automated abuse tools designed to overload endpoints, scrape other creators&apos;
                hosted scripts, or circumvent HWID and license key protections.
              </li>
              <li>
                Content that infringes third-party copyrights, trademarks, or violates applicable
                local or international laws.
              </li>
            </ul>
          </section>

          <section className="space-y-2">
            <h4 className="font-semibold text-slate-100">4. Capacity Limits &amp; Availability</h4>
            <p className="text-slate-400">
              Individual uploaded or pasted scripts are capped at 40 MB (41,943,040 bytes). While
              Keystone Lua employs memory indexing, async storage flushes, and Brotli/Gzip delivery
              for fast global loading, the service is provided on an &quot;as-is&quot; basis without
              guarantees of uninterrupted uptime or absolute immunity against third-party reverse
              engineering.
            </p>
          </section>

          <section className="space-y-2">
            <h4 className="font-semibold text-slate-100">5. Account Responsibility &amp; Enforcement</h4>
            <p className="text-slate-400">
              You are responsible for safeguarding your login credentials, profile password, and
              issued authentication keys. Accounts or endpoints found distributing harmful payloads
              or violating acceptable use rules may be disabled without prior notice. You may delete
              your scripts and keys at any time from your workspace.
            </p>
          </section>
        </article>
      )}

      {section === 'privacy' && (
        <article className="bg-[#121722] border border-[#252E42] rounded-xl p-6 sm:p-8 space-y-6 text-sm text-slate-300 leading-relaxed">
          <header className="space-y-2 pb-4 border-b border-[#252E42]">
            <p className="text-xs font-mono text-sky-400">Data Protection · Effective 2026</p>
            <h3 className="font-display text-xl sm:text-2xl font-bold text-slate-100">
              Privacy Policy
            </h3>
          </header>

          <section className="space-y-2">
            <h4 className="font-semibold text-slate-100">1. Information We Collect</h4>
            <ul className="list-disc pl-5 space-y-1.5 text-slate-400">
              <li>
                <span className="text-slate-200 font-medium">Account Identity:</span> Display name,
                email address, authentication provider type (Google or Email/Password), email
                verification flag, and optional avatar URL.
              </li>
              <li>
                <span className="text-slate-200 font-medium">Script Payloads &amp; Metadata:</span>{' '}
                Script titles, descriptions, byte sizes, SHA-256 digests, selected obfuscator engine
                (Catph, AZT, Mercury, Oxyfuscator, Cirus Obfuscator, Boronide, or IronBrew 2),
                uploaded source files, and pre-compiled delivery caches.
              </li>
              <li>
                <span className="text-slate-200 font-medium">Licensing &amp; Request Telemetry:</span>{' '}
                Creator-issued <code className="font-mono">script_key</code> strings, key active/expiry
                status, client HWID values bound on first execution, and recent access log events
                (timestamp, client user-agent header, and outcome).
              </li>
            </ul>
          </section>

          <section className="space-y-2">
            <h4 className="font-semibold text-slate-100">2. How We Use Information</h4>
            <p className="text-slate-400">
              Information is processed strictly to authenticate workspace sessions reliably, restore
              your hosted scripts across restarts, enforce <code className="font-mono">script_key</code>{' '}
              and HWID licensing, block unauthorized browser scraping via 403 responses, compress and
              cache Lua payloads for fast global loading, and surface audit logs inside your vault.
            </p>
          </section>

          <section className="space-y-2">
            <h4 className="font-semibold text-slate-100">3. No Sale or Public Sharing</h4>
            <p className="text-slate-400">
              Keystone Lua never sells, rents, or discloses your private Lua source files,
              obfuscated builds, email addresses, or access keys to advertisers or data brokers.
            </p>
          </section>

          <section className="space-y-2">
            <h4 className="font-semibold text-slate-100">4. Retention &amp; Deletion</h4>
            <p className="text-slate-400">
              Deleting a script from Script Vault immediately removes its source payload, metadata
              record, and pre-compiled memory and disk caches. Deleting an auth key immediately
              revokes future access for that token.
            </p>
          </section>

          <section className="space-y-2">
            <h4 className="font-semibold text-slate-100">5. Security Controls</h4>
            <p className="text-slate-400">
              Sessions are protected by persistent server-side HMAC tokens, passwords are salted
              and hashed with scrypt or handled via Firebase Authentication, browser navigations to
              loader endpoints are restricted with HTTP 403 isolation, and session tokens stay
              scoped strictly to your authenticated browser session.
            </p>
          </section>
        </article>
      )}

      {section === 'faq' && (
        <article className="bg-[#121722] border border-[#252E42] rounded-xl p-6 sm:p-8 space-y-6 text-sm text-slate-300 leading-relaxed">
          <header className="space-y-2 pb-4 border-b border-[#252E42]">
            <p className="text-xs font-mono text-sky-400">Architecture &amp; Troubleshooting</p>
            <h3 className="font-display text-xl sm:text-2xl font-bold text-slate-100">
              Security &amp; Performance FAQ
            </h3>
          </header>

          <div className="divide-y divide-[#252E42] border-y border-[#252E42]">
            <div className="py-4 space-y-1.5">
              <h4 className="font-semibold text-slate-100">
                Why does Keystone Lua load rapidly from any country?
              </h4>
              <p className="text-slate-400 text-xs leading-relaxed">
                Compiled Lua payloads and metadata stay hot in RAM using O(1) indexes and bounded
                LRU caches, eliminating disk I/O stalls during bursts. Responses negotiate pre-cached
                Brotli (<code className="font-mono text-slate-200">br</code>) and Gzip compression
                alongside <code className="font-mono text-slate-200">ETag</code> conditional{' '}
                <code className="font-mono text-slate-200">304</code> checks so high-latency
                connections transfer dramatically fewer bytes.
              </p>
            </div>

            <div className="py-4 space-y-1.5">
              <h4 className="font-semibold text-slate-100">
                Why do large scripts run cleanly without freezing Roblox?
              </h4>
              <p className="text-slate-400 text-xs leading-relaxed">
                Small scripts receive full Catph or AZT virtualization; medium scripts (16 KB – 250
                KB) automatically select Catph&apos;s Fast VM profile; and large payloads (above 250
                KB / 350 KB up to 40 MB) stream via native Luau{' '}
                <code className="font-mono text-slate-200">buffer.create</code> and{' '}
                <code className="font-mono text-slate-200">buffer.writeu8</code> decoding with zero
                string-table garbage spikes.
              </p>
            </div>

            <div className="py-4 space-y-1.5">
              <h4 className="font-semibold text-slate-100">
                How does the 403 Endpoint stop direct browser dumps?
              </h4>
              <p className="text-slate-400 text-xs leading-relaxed">
                Visiting any public or protected script URL from a desktop or mobile browser returns
                the HTTP 403 Unauthorized Endpoint page. Clicking Protected Loader triggers an infinite
                redirect loop back onto the 403 page, while legitimate Lua runtime clients receive
                the compiled script directly.
              </p>
            </div>

            <div className="py-4 space-y-1.5">
              <h4 className="font-semibold text-slate-100">
                How do HWID locks and key resets work?
              </h4>
              <p className="text-slate-400 text-xs leading-relaxed">
                When a user runs a key-protected loadstring for the first time, the server binds
                their device HWID to that key. Subsequent executions from a different device return
                HTTP 403 unless you click <span className="text-slate-200">Reset HWID</span> or
                issue a new key inside <span className="text-slate-200">Auth Keys</span>.
              </p>
            </div>

            <div className="py-4 space-y-1.5">
              <h4 className="font-semibold text-slate-100">
                Why does the private preview URL fail inside Roblox HttpGet?
              </h4>
              <p className="text-slate-400 text-xs leading-relaxed">
                Private developer preview domains (<code className="font-mono text-slate-200">ais-dev-…</code>)
                require browser login cookies, so external Roblox{' '}
                <code className="font-mono text-slate-200">HttpGet</code> clients are blocked before
                reaching the server. Publish your app and copy the loadstring from your public URL.
              </p>
            </div>
          </div>
        </article>
      )}
    </div>
  );
}
