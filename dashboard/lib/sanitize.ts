import DOMPurify from "isomorphic-dompurify";

// Санітизація примітки оператора: дозволено лише базові теги форматування без атрибутів (fail-closed)
export function sanitizeNote(html: string): string {
  try {
    return DOMPurify.sanitize(String(html ?? ""), {
      ALLOWED_TAGS: ["b", "i", "em", "strong", "br"],
      ALLOWED_ATTR: [],
    });
  } catch {
    return "";
  }
}
