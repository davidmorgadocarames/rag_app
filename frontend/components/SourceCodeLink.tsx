// AGPL-3.0 full-source obligation (PyMuPDF/pymupdf4llm/pymupdf-layout ship in the backend
// image — see README.md's "Licences and attribution" section): a visible, unauthenticated
// link to the public repository on every page, so a user of the running network service can
// always reach the corresponding source. Rendered from the root layout, never behind a
// feature flag or a dormant stage — this is a legal control, not a product feature.
//
// No approved mockup covers this link; it follows the app's existing small-print styling
// (muted steel text, amber on hover/focus, the same focus ring every other link in the app
// uses) rather than introducing a new visual language.
const SOURCE_CODE_URL = "https://github.com/davidmorgadocarames/rag_app";

export default function SourceCodeLink() {
  return (
    <a
      href={SOURCE_CODE_URL}
      target="_blank"
      rel="noopener noreferrer"
      className="fixed bottom-2 right-3 z-40 text-[10px] uppercase tracking-[0.14em] text-vault-steel underline-offset-2 transition-colors hover:text-vault-amber hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-vault-amber"
    >
      Source code
    </a>
  );
}
