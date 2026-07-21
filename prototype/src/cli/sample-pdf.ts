/**
 * Minimal, dependency-free PDF writer — just enough to produce a real,
 * openable one-page PDF to sign in the demo, so the repo ships no binaries and
 * `npm run demo` is fully reproducible from source.
 */
function esc(s: string): string {
  return s.replace(/([()\\])/g, "\\$1");
}

export function makeSamplePdf(title: string, lines: string[]): Buffer {
  const objs: string[] = [];
  objs.push("<</Type/Catalog/Pages 2 0 R>>");
  objs.push("<</Type/Pages/Kids[3 0 R]/Count 1>>");
  objs.push(
    "<</Type/Page/Parent 2 0 R/MediaBox[0 0 595 842]" +
      "/Resources<</Font<</F1 5 0 R>>>>/Contents 4 0 R>>",
  );

  let text = `BT /F1 18 Tf 72 780 Td (${esc(title)}) Tj ET\n`;
  let y = 744;
  for (const ln of lines) {
    text += `BT /F1 12 Tf 72 ${y} Td (${esc(ln)}) Tj ET\n`;
    y -= 20;
  }
  objs.push(`<</Length ${Buffer.byteLength(text, "latin1")}>>\nstream\n${text}endstream`);
  objs.push("<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>");

  let pdf = "%PDF-1.4\n";
  const offsets: number[] = [];
  objs.forEach((body, i) => {
    offsets.push(Buffer.byteLength(pdf, "latin1"));
    pdf += `${i + 1} 0 obj\n${body}\nendobj\n`;
  });

  const xrefOffset = Buffer.byteLength(pdf, "latin1");
  const size = objs.length + 1;
  pdf += `xref\n0 ${size}\n0000000000 65535 f \n`;
  for (const off of offsets) pdf += `${String(off).padStart(10, "0")} 00000 n \n`;
  pdf += `trailer\n<</Size ${size}/Root 1 0 R>>\nstartxref\n${xrefOffset}\n%%EOF`;

  return Buffer.from(pdf, "latin1");
}
