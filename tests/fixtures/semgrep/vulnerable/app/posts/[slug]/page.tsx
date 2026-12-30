import React from 'react';
import DOMPurify from 'isomorphic-dompurify';

type Props = { params: { slug: string }; html: string };

export default function Page({ html }: Props) {
  // ruleid: leas-react-dangerously-set-inner-html
  return <div className="post" dangerouslySetInnerHTML={{ __html: html }} />;
}

export function FromProp({ content }: { content: { __html: string } }) {
  // ruleid: leas-react-dangerously-set-inner-html
  return <section dangerouslySetInnerHTML={content} />;
}

export function Created({ html }: Props) {
  // ruleid: leas-react-dangerously-set-inner-html
  return React.createElement('div', { dangerouslySetInnerHTML: { __html: html } });
}

export function Sanitized({ html }: Props) {
  // ok: leas-react-dangerously-set-inner-html
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;
}

export function Static() {
  // ok: leas-react-dangerously-set-inner-html
  return <div dangerouslySetInnerHTML={{ __html: '<b>static</b>' }} />;
}
