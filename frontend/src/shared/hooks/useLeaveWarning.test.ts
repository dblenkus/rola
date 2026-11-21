import { renderHook } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import useLeaveWarning from './useLeaveWarning';

// Whether the browser would ask before it leaves the page.
function leaveAsks(): boolean {
  const event = new Event('beforeunload', { cancelable: true });
  window.dispatchEvent(event);
  return event.defaultPrevented;
}

describe('useLeaveWarning', () => {
  it('asks before the page is left only while active', () => {
    const { rerender, unmount } = renderHook(
      ({ active }) => useLeaveWarning(active),
      { initialProps: { active: false } },
    );
    expect(leaveAsks()).toBe(false);
    rerender({ active: true });
    expect(leaveAsks()).toBe(true);
    rerender({ active: false });
    expect(leaveAsks()).toBe(false);
    rerender({ active: true });
    unmount();
    expect(leaveAsks()).toBe(false);
  });
});
