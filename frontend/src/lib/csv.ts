/**
 * Formula-safe CSV export and download helpers.
 * Neutralizes leading =, +, -, @, tab, and CR characters to prevent spreadsheet formula injection.
 */

export function sanitizeCsvCell(value: unknown): string {
  const raw = value === null || value === undefined ? "" : String(value);
  const safe = raw.length > 0 && ["=", "+", "-", "@", "\t", "\r"].includes(raw[0])
    ? `'${raw}`
    : raw;
  if (safe.includes(",") || safe.includes('"') || safe.includes("\n")) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

export function downloadCsvFile(
  filename: string,
  headers: string[],
  rows: Array<Array<unknown>>,
): void {
  const lines = [
    headers.map((h) => sanitizeCsvCell(h)).join(","),
    ...rows.map((row) => row.map((cell) => sanitizeCsvCell(cell)).join(",")),
  ];
  const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8;" });
  downloadBlobFile(blob, filename);
}

export function downloadJsonFile(filename: string, data: unknown): void {
  const blob = new Blob([JSON.stringify(data, null, 2)], {
    type: "application/json;charset=utf-8;",
  });
  downloadBlobFile(blob, filename);
}

export function downloadBlobFile(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}
