"use client";

// Client-side output-rendering hardening (DEC-215 c). The one React component any future
// renderer of model/tool output must use instead of hand-rolling its own escaping promise
// (`PlanPanel.tsx`, `NotFoundVault.tsx`, `QrCode.tsx` each currently carry their own
// hand-written "never dangerouslySetInnerHTML" comment -- this is the shared mechanism that
// makes that an enforced property instead of three separate promises).
//
// All sanitization/parsing lives in `lib/safeAssistantOutput.ts` (pure, DOM-free, unit-tested
// directly with `node --test`); this file is deliberately a thin, hard-to-get-wrong 1:1
// mapping from a `SafeContentNode` tree to plain React elements -- text nodes are always
// passed as a JSX text child (React escapes them automatically), never through
// `dangerouslySetInnerHTML` and never through a markdown/HTML-string renderer. The
// `no-danger`/`no-script-url` ESLint rules (`eslint.config.mjs`) and the filesystem-walking
// gate check (`lib/safeAssistantOutput.test.ts`) both fail the build if any OTHER `.tsx` file
// in this app ever reintroduces either pattern, so this component stays the single place that
// is allowed to need this much care.
//
// Not wired into `app/chat/page.tsx` yet (open question 1 in the implementation brief) --
// today's chat page keeps its own plain `<p>{m.content}</p>` unchanged; this component exists
// so the NEXT surface that needs to render model/tool output (a diff viewer, an HTML report,
// a clickable citation) imports this instead of inventing its own sanitization.
import type { ReactNode } from "react";

import {
  sanitizeAssistantOutput,
  type SafeContentNode,
  type SanitizeOptions,
} from "@/lib/safeAssistantOutput";

export interface SafeAssistantOutputProps {
  /** Raw, untrusted model/tool output text. */
  content: string;
  /**
   * Enable the narrow Markdown subset (bold/italic/inline+fenced code/safe links). Default
   * `false`: plain escaped text, byte-for-byte what `app/chat/page.tsx`'s own
   * `<p>{m.content}</p>` renders today.
   */
  allowMarkdown?: SanitizeOptions["allowMarkdown"];
  className?: string;
}

function renderNode(node: SafeContentNode, key: number): ReactNode {
  switch (node.type) {
    case "text":
      return node.value;
    case "bold":
      return <strong key={key}>{node.children.map(renderNode)}</strong>;
    case "italic":
      return <em key={key}>{node.children.map(renderNode)}</em>;
    case "code":
      return <code key={key}>{node.value}</code>;
    case "codeBlock":
      return (
        <pre key={key}>
          <code>{node.value}</code>
        </pre>
      );
    case "link":
      // rel="noopener noreferrer" (T15.11.x-equivalent hygiene, already required by
      // eslint-plugin-react's `jsx-no-target-blank`): `href` is always an already-sanitized
      // http(s)/mailto URL -- `sanitizeAssistantOutput` never produces a `link` node for any
      // other scheme (see `sanitizeHref` in `lib/safeAssistantOutput.ts`).
      return (
        <a key={key} href={node.href} target="_blank" rel="noopener noreferrer">
          {node.children.map(renderNode)}
        </a>
      );
    default:
      return null;
  }
}

export default function SafeAssistantOutput({
  content,
  allowMarkdown,
  className,
}: SafeAssistantOutputProps) {
  const nodes = sanitizeAssistantOutput(content, { allowMarkdown });
  const children = nodes.map((node, index) => renderNode(node, index));
  // Plain-text mode (default) can never produce a block-level child (no `codeBlock` node is
  // ever returned when `allowMarkdown` is off) -- a <p>, identical to today's
  // `<p>{m.content}</p>`. Markdown mode can include a `<pre>` (a fenced code block), which is
  // invalid HTML nested inside a <p> (browsers would silently close the <p> early) -- a <div>
  // is always valid there and renders identically for plain inline content.
  return allowMarkdown ? (
    <div className={className}>{children}</div>
  ) : (
    <p className={className}>{children}</p>
  );
}
