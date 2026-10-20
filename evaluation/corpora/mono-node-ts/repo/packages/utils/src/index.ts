/**
 * Generic string and date utilities.
 *
 * NOTE: No package in this workspace imports @mono/utils. It was scaffolded
 * during the initial monorepo setup but its consumers were not migrated before
 * the library was superseded by inline helpers.
 */

export function slugify(text: string): string {
  return text
    .toLowerCase()
    .trim()
    .replace(/\s+/g, '-')
    .replace(/[^a-z0-9-]/g, '');
}

export function formatISODate(date: Date): string {
  return date.toISOString().slice(0, 10);
}

export function truncate(text: string, maxLength: number): string {
  if (text.length <= maxLength) return text;
  return text.slice(0, maxLength - 1) + '…';
}
