/**
 * Moves the keyboard to an element of the next render: a list item someone goes back to after its
 * details, where focus would otherwise fall to the top of the page with the button they pressed.
 */
export function focusAfterRender(id: string): void {
  requestAnimationFrame(() => document.getElementById(id)?.focus());
}
