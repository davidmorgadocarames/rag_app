// xss-js-02
function Comment({ comment }: { comment: string }) {
// ruleid: xss-dangerously-set-inner-html-jsx
  return <div dangerouslySetInnerHTML={{ __html: comment }} />;
}

// ok: xss-dangerously-set-inner-html-jsx
function Comment({ comment }: { comment: string }) {
  return <div>{comment}</div>;
}
