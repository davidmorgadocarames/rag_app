// T16.5.4 (block 16-T): the privacy text names the optional, anonymous pipeline telemetry.
// Static server component: no data fetching, nothing about the visitor is read or echoed.
// Public route (not in lib/authGuard.ts's PROTECTED_PATHS). The wording must stay in step
// with backend/src/rag_app/tracing.py's closed attribute allow-list and
// docs/adr/adr_phase16_tracing.md.
export const metadata = { title: "Privacy" };

export default function PrivacyPage() {
  return (
    <main className="mx-auto flex min-h-screen max-w-2xl flex-col justify-center gap-6 px-6 py-10">
      <h1 className="text-2xl font-bold tracking-[0.12em] text-vault-steel-light">
        Privacy
      </h1>
      <section
        aria-labelledby="telemetry-heading"
        className="flex flex-col gap-3"
      >
        <h2
          id="telemetry-heading"
          className="text-lg font-semibold text-vault-steel-light"
        >
          Anonymous pipeline telemetry
        </h2>
        <p>
          This is optional and off by default. If the operator of this
          installation turns it on, the server sends anonymous technical data
          about each answer to a tracing service (Langfuse) that the same
          operator runs on its own infrastructure.
        </p>
        <p>
          At most it contains: which processing steps ran and how long each
          took, whether the answer was streamed, whether a step failed (the kind
          of error, never its message), the model name, token counts, and the
          internal ids and relevance scores of the document excerpts used.
        </p>
        <p>
          It never contains your questions, the answers, the content of your
          conversations, your account, e-mail address, IP address or any
          conversation or session id. Each request gets a new random trace id
          that is not linked to you, so this data is not personal data and is
          not part of a data export or an account deletion.
        </p>
      </section>
    </main>
  );
}
