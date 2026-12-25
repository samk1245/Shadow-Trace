import { useCallback, useEffect, useState } from "react";

export type VaultEntityType = "url" | "file" | "email" | "login" | "ioc" | "incident";

export interface VaultEvidenceItem {
  id: string;
  entityType: VaultEntityType;
  entityId: string;
  title: string;
  subtitle: string;
  severityOrVerdict: string;
  note: string;
  bookmarkedAt: string;
}

const VAULT_EVENT = "shadowtrace-vault-updated";

function storageKey(workspaceId: string): string {
  return `shadowtrace.vault.${workspaceId}`;
}

function readVault(workspaceId: string): VaultEvidenceItem[] {
  if (typeof window === "undefined" || !workspaceId) {
    return [];
  }
  try {
    const raw = window.localStorage?.getItem(storageKey(workspaceId));
    if (!raw) {
      return [];
    }
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as VaultEvidenceItem[]) : [];
  } catch {
    return [];
  }
}

function writeVault(workspaceId: string, items: VaultEvidenceItem[]): void {
  if (typeof window === "undefined" || !workspaceId) {
    return;
  }
  try {
    window.localStorage?.setItem(storageKey(workspaceId), JSON.stringify(items));
    window.dispatchEvent(new CustomEvent(VAULT_EVENT, { detail: { workspaceId } }));
  } catch {
    // Ignore storage quota errors in constrained environments
  }
}

export function useEvidenceVault(workspaceId: string) {
  const [items, setItems] = useState<VaultEvidenceItem[]>(() => readVault(workspaceId));

  useEffect(() => {
    setItems(readVault(workspaceId));
  }, [workspaceId]);

  useEffect(() => {
    const handleSync = (evt: Event) => {
      const detail = (evt as CustomEvent<{ workspaceId?: string }>).detail;
      if (!detail?.workspaceId || detail.workspaceId === workspaceId) {
        setItems(readVault(workspaceId));
      }
    };
    window.addEventListener(VAULT_EVENT, handleSync);
    return () => window.removeEventListener(VAULT_EVENT, handleSync);
  }, [workspaceId]);

  const bookmarkEvidence = useCallback(
    (entry: Omit<VaultEvidenceItem, "id" | "bookmarkedAt" | "note"> & { note?: string }) => {
      const current = readVault(workspaceId);
      const existing = current.find(
        (x) => x.entityType === entry.entityType && x.entityId === entry.entityId,
      );
      if (existing) {
        return existing;
      }
      const nextItem: VaultEvidenceItem = {
        id: `${entry.entityType}:${entry.entityId}`,
        entityType: entry.entityType,
        entityId: entry.entityId,
        title: entry.title,
        subtitle: entry.subtitle,
        severityOrVerdict: entry.severityOrVerdict,
        note: entry.note ?? "",
        bookmarkedAt: new Date().toISOString(),
      };
      const updated = [nextItem, ...current].slice(0, 100);
      writeVault(workspaceId, updated);
      setItems(updated);
      return nextItem;
    },
    [workspaceId],
  );

  const updateNote = useCallback(
    (id: string, note: string) => {
      const updated = readVault(workspaceId).map((item) =>
        item.id === id ? { ...item, note } : item,
      );
      writeVault(workspaceId, updated);
      setItems(updated);
    },
    [workspaceId],
  );

  const removeEvidence = useCallback(
    (id: string) => {
      const updated = readVault(workspaceId).filter((item) => item.id !== id);
      writeVault(workspaceId, updated);
      setItems(updated);
    },
    [workspaceId],
  );

  const isBookmarked = useCallback(
    (entityType: VaultEntityType, entityId: string) =>
      items.some((x) => x.entityType === entityType && x.entityId === entityId),
    [items],
  );

  return {
    items,
    bookmarkEvidence,
    updateNote,
    removeEvidence,
    isBookmarked,
  };
}

const SEARCH_HISTORY_EVENT = "shadowtrace-search-history-updated";

function searchHistoryKey(workspaceId: string): string {
  return `shadowtrace.search_history.${workspaceId}`;
}

function readSearchHistory(workspaceId: string): string[] {
  if (typeof window === "undefined" || !workspaceId) {
    return [];
  }
  try {
    const raw = window.localStorage?.getItem(searchHistoryKey(workspaceId));
    if (!raw) {
      return [];
    }
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed)
      ? parsed.filter((x): x is string => typeof x === "string" && x.trim().length > 0)
      : [];
  } catch {
    return [];
  }
}

function writeSearchHistory(workspaceId: string, entries: string[]): void {
  if (typeof window === "undefined" || !workspaceId) {
    return;
  }
  try {
    window.localStorage?.setItem(searchHistoryKey(workspaceId), JSON.stringify(entries));
    window.dispatchEvent(new CustomEvent(SEARCH_HISTORY_EVENT, { detail: { workspaceId } }));
  } catch {
    // Ignore storage quota errors
  }
}

export function useSearchHistory(workspaceId: string) {
  const [history, setHistory] = useState<string[]>(() => readSearchHistory(workspaceId));

  useEffect(() => {
    setHistory(readSearchHistory(workspaceId));
  }, [workspaceId]);

  useEffect(() => {
    const handleSync = (evt: Event) => {
      const detail = (evt as CustomEvent<{ workspaceId?: string }>).detail;
      if (!detail?.workspaceId || detail.workspaceId === workspaceId) {
        setHistory(readSearchHistory(workspaceId));
      }
    };
    window.addEventListener(SEARCH_HISTORY_EVENT, handleSync);
    return () => window.removeEventListener(SEARCH_HISTORY_EVENT, handleSync);
  }, [workspaceId]);

  const recordSearch = useCallback(
    (query: string) => {
      const cleaned = query.trim();
      if (cleaned.length < 2) {
        return;
      }
      const next = [
        cleaned,
        ...readSearchHistory(workspaceId).filter(
          (item) => item.toLowerCase() !== cleaned.toLowerCase(),
        ),
      ].slice(0, 10);
      writeSearchHistory(workspaceId, next);
      setHistory(next);
    },
    [workspaceId],
  );

  const removeSearch = useCallback(
    (query: string) => {
      const next = readSearchHistory(workspaceId).filter((item) => item !== query);
      writeSearchHistory(workspaceId, next);
      setHistory(next);
    },
    [workspaceId],
  );

  const clearHistory = useCallback(() => {
    writeSearchHistory(workspaceId, []);
    setHistory([]);
  }, [workspaceId]);

  return {
    history,
    recordSearch,
    removeSearch,
    clearHistory,
  };
}
