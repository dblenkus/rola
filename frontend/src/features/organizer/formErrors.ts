export type SplitFormErrors<Field extends string> = Partial<
  Record<Field | 'non_field_errors', string[]>
>;

// Sorts the server's errors (as formErrors reads them) by the fields that a
// form shows. The messages of any other key, such as a field the form does
// not have, go to non_field_errors with the server's own, so none is lost.
export function splitFormErrors<Field extends string>(
  errors: Record<string, string[]>,
  fields: readonly Field[],
): SplitFormErrors<Field> {
  const result: SplitFormErrors<Field> = {};
  const other: string[] = [];
  for (const [key, messages] of Object.entries(errors)) {
    const field = fields.find((name) => name === key);
    if (field === undefined) {
      other.push(...messages);
    } else {
      result[field] = messages;
    }
  }
  if (other.length) result.non_field_errors = other;
  return result;
}
