"use client";

import { useEffect, useState, useCallback } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "@/lib/api";
import { type SSOSettings } from "@/lib/api/client";
import { toast } from "@/lib/toast";
import { RETENTION_STORAGE, SETTINGS_TAB_IDS } from "./_constants";
import { useAdminKey } from "@/hooks/useAdminKey";
import { useHealth, useHealthDetail } from "@/hooks/useHealth";
import { useEnumParam } from "@/hooks/useUrlState";
import { isSessionCredential } from "@/lib/session";

export function useSettingsPage() {
  const [tab, setTab] = useEnumParam("tab", SETTINGS_TAB_IDS, "access");
  const [adminKey, setAdminKey] = useAdminKey();
  // The key in use. A company session is none, and is not something to edit.
  const key = isSessionCredential(adminKey) ? "" : adminKey;
  const [draft, setDraft] = useState(key);
  const [saved, setSaved] = useState(adminKey);
  const [retention, setRetention] = useState<string>("30");
  const qc = useQueryClient();

  useEffect(() => {
    if (typeof window === "undefined") return;
    setRetention(window.localStorage.getItem(RETENTION_STORAGE) || "30");
  }, []);

  useEffect(() => {
    setDraft(key);
  }, [key]);

  useEffect(() => {
    setSaved(adminKey);
  }, [adminKey]);

  // `up` is what the proxy tells anyone; `health` and `runtime` need the admin key.
  const { data: up, detail: health, detailState, reading } = useHealth();
  const { data: runtime, reading: runtimeReading } = useHealthDetail(tab === "runtime");

  const {
    data: ssoConfig,
    isLoading: ssoLoading,
    error: ssoError,
  } = useQuery({
    queryKey: ["tamga-sso", saved],
    queryFn: () => api.getSSOSettings(saved),
    enabled: !!saved && tab === "sso",
  });

  const saveSSO = useCallback(
    async (cfg: Partial<SSOSettings>) => {
      await api.updateSSOSettings(saved, cfg);
      qc.invalidateQueries({ queryKey: ["tamga-sso"] });
    },
    [saved, qc],
  );

  function saveAdminKey() {
    setAdminKey(draft);
    setSaved(draft);
    toast.success("Admin key saved");
  }

  function saveRetention() {
    if (typeof window === "undefined") return;
    window.localStorage.setItem(RETENTION_STORAGE, retention);
    toast.success("Dashboard window saved", `${retention} days`);
  }

  return {
    tab,
    setTab,
    draft,
    setDraft,
    /** The credential this console's calls are made with. */
    saved,
    /** The admin key in use, if one is. */
    savedKey: isSessionCredential(saved) ? "" : saved,
    retention,
    setRetention,
    up,
    health,
    detailState,
    /** How the health answer, and the runtime detail, may be shown: see readHealth. */
    reading,
    runtimeReading,
    runtime,
    ssoConfig,
    ssoLoading,
    ssoError,
    saveSSO,
    saveAdminKey,
    saveRetention,
  };
}
