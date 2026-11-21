import { useEffect } from 'react';

// Has the browser ask before it leaves or reloads the page while `active`,
// such as while a form holds changes that are not saved. The browser words
// the question itself. Navigation inside the app does not unload the page,
// so it is not asked about.
export default function useLeaveWarning(active: boolean): void {
  useEffect(() => {
    if (!active) return;
    const listener = (event: BeforeUnloadEvent): void => {
      event.preventDefault();
    };
    window.addEventListener('beforeunload', listener);
    return () => window.removeEventListener('beforeunload', listener);
  }, [active]);
}
