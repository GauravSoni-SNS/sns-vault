// The small part of the Chrome extension API this extension uses.
//
// Declared here instead of installing @types/chrome: the extension should
// depend on as little as possible, and this list doubles as a record of every
// browser capability it touches.

declare namespace chrome {
  namespace runtime {
    const id: string | undefined;
    const lastError: { message?: string } | undefined;
    interface MessageSender {
      tab?: { id?: number; url?: string };
      frameId?: number;
      url?: string;
      id?: string;
    }
    function getURL(path: string): string;
    function getContexts(filter: { contextTypes?: string[]; documentUrls?: string[] }): Promise<unknown[]>;
    function sendMessage<T = unknown>(message: unknown): Promise<T>;
    const onMessage: {
      addListener(
        cb: (message: any, sender: MessageSender, sendResponse: (response?: unknown) => void) => boolean | void,
      ): void;
    };
  }
  namespace tabs {
    interface Tab {
      id?: number;
      url?: string;
      windowId?: number;
    }
    function sendMessage<T = unknown>(tabId: number, message: unknown): Promise<T>;
    function query(q: { url?: string | string[]; active?: boolean; currentWindow?: boolean; lastFocusedWindow?: boolean }): Promise<Tab[]>;
    function get(tabId: number): Promise<Tab>;
    function create(p: { url: string; active?: boolean }): Promise<Tab>;
    function update(tabId: number, p: { active?: boolean }): Promise<Tab>;
    const onRemoved: { addListener(cb: (tabId: number) => void): void };
  }
  /** A hidden extension page: keeps the shared vault worker running, and copies to the clipboard. */
  namespace offscreen {
    function createDocument(p: { url: string; reasons: string[]; justification: string }): Promise<void>;
  }
  namespace windows {
    function update(windowId: number, p: { focused?: boolean }): Promise<unknown>;
  }
  namespace storage {
    interface Area {
      get(keys?: string | string[] | null): Promise<Record<string, any>>;
      set(items: Record<string, unknown>): Promise<void>;
      remove(keys: string | string[]): Promise<void>;
    }
    /** Kept in memory only, never written to disk; cleared when the browser closes. */
    const session: Area & { setAccessLevel?(o: { accessLevel: string }): Promise<void> };
    const local: Area;
  }
}
