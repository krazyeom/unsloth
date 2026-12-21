// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { useT } from "@/i18n";
import { Folder02Icon } from "@/lib/folder-icons";
import { cn } from "@/lib/utils";
import {
  Alert02Icon,
  ArrowLeft01Icon,
  CheckmarkCircle02Icon,
  ComputerTerminal01Icon,
  Key01Icon,
} from "@hugeicons/core-free-icons";
import { HugeiconsIcon } from "@hugeicons/react";
import { useEffect, useState } from "react";
import {
  type SshBrowseResponse,
  type SshLocalConfigResponse,
  type SshLocalHostEntry,
  type SshTestResponse,
  browseSshFolder,
  getLocalSshConfig,
  testSshConnection,
} from "../api/chat-api";
import type {
  SshAuthMethod,
  SshWorkingFolderConfig,
  SshWorkingFolderInput,
} from "../types";

export type SshFolderSelection = {
  ssh: SshWorkingFolderInput;
  displayName: string;
  branch?: string | null;
};

function formatDisplay(cfg: SshWorkingFolderInput, resolvedPath?: string): string {
  const user = cfg.username?.trim() ? `${cfg.username.trim()}@` : "";
  const host = cfg.hostAlias?.trim() && cfg.authMethod === "ssh_config"
    ? cfg.hostAlias.trim()
    : cfg.host.trim();
  const port = cfg.port && cfg.port !== 22 ? `:${cfg.port}` : "";
  return `${user}${host}${port}:${resolvedPath ?? cfg.remotePath.trim()}`;
}

export function SshFolderDialog({
  open,
  onOpenChange,
  onSelect,
  projectId,
  initialConfig,
  allowLocalConfig,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onSelect: (selection: SshFolderSelection) => void | Promise<void>;
  projectId?: string | null;
  initialConfig?: SshWorkingFolderConfig | null;
  allowLocalConfig: boolean;
}) {
  const t = useT();
  const [host, setHost] = useState(initialConfig?.host ?? "");
  const [port, setPort] = useState(String(initialConfig?.port ?? 22));
  const [username, setUsername] = useState(initialConfig?.username ?? "");
  const [remotePath, setRemotePath] = useState(initialConfig?.remotePath ?? "");
  const [authMethod, setAuthMethod] = useState<SshAuthMethod>(
    initialConfig?.authMethod ?? (allowLocalConfig ? "key_path" : "key_content"),
  );
  const [keyPath, setKeyPath] = useState(initialConfig?.keyPath ?? "");
  const [hostAlias, setHostAlias] = useState(initialConfig?.hostAlias ?? "");
  const [privateKey, setPrivateKey] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [clearPassphrase, setClearPassphrase] = useState(false);

  const [localConfig, setLocalConfig] = useState<SshLocalConfigResponse | null>(null);
  const [loadingLocal, setLoadingLocal] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);

  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<SshTestResponse | null>(null);
  const [testError, setTestError] = useState<string | null>(null);

  const [browsing, setBrowsing] = useState(false);
  const [browseLoading, setBrowseLoading] = useState(false);
  const [browseError, setBrowseError] = useState<string | null>(null);
  const [browseData, setBrowseData] = useState<SshBrowseResponse | null>(null);
  const [showHidden, setShowHidden] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!open) return;
    setHost(initialConfig?.host ?? "");
    setPort(String(initialConfig?.port ?? 22));
    setUsername(initialConfig?.username ?? "");
    setRemotePath(initialConfig?.remotePath ?? "");
    setAuthMethod(
      initialConfig?.authMethod ?? (allowLocalConfig ? "key_path" : "key_content"),
    );
    setKeyPath(initialConfig?.keyPath ?? "");
    setHostAlias(initialConfig?.hostAlias ?? "");
    setPrivateKey("");
    setPassphrase("");
    setClearPassphrase(false);
    setTestResult(null);
    setTestError(null);
    setBrowsing(false);
    setBrowseData(null);
    setBrowseError(null);
  }, [open, initialConfig, allowLocalConfig]);

  useEffect(() => {
    if (!open || !allowLocalConfig) return;
    let active = true;
    setLoadingLocal(true);
    setLocalError(null);
    void getLocalSshConfig()
      .then((data) => {
        if (active) setLocalConfig(data);
      })
      .catch((err) => {
        if (active) {
          setLocalError(err instanceof Error ? err.message : String(err));
        }
      })
      .finally(() => {
        if (active) setLoadingLocal(false);
      });
    return () => {
      active = false;
    };
  }, [open, allowLocalConfig]);

  const parsedPort = Number(port);
  const validPort = Number.isInteger(parsedPort) && parsedPort >= 1 && parsedPort <= 65535;
  const keepSavedSecrets = Boolean(
    projectId &&
      initialConfig &&
      (initialConfig.hasPrivateKey || initialConfig.hasPassphrase),
  );

  function buildInput(pathOverride?: string): SshWorkingFolderInput {
    return {
      host: host.trim(),
      port: validPort ? parsedPort : 22,
      username: username.trim() || null,
      remotePath: (pathOverride ?? remotePath).trim(),
      authMethod,
      keyPath:
        authMethod === "key_path" || authMethod === "ssh_config"
          ? keyPath.trim() || null
          : null,
      hostAlias: authMethod === "ssh_config" ? hostAlias.trim() || host.trim() || null : null,
      privateKey: authMethod === "key_content" && privateKey.trim() ? privateKey : null,
      passphrase: !clearPassphrase && passphrase ? passphrase : null,
      strictHostKeyChecking: "accept-new",
      keepSavedSecrets,
      clearPassphrase,
    };
  }

  function applyLocalHost(entry: SshLocalHostEntry) {
    setHostAlias(entry.alias);
    setHost(entry.host);
    setPort(String(entry.port || 22));
    setUsername(entry.username ?? "");
    if (entry.keyPath) {
      setKeyPath(entry.keyPath);
    }
    setAuthMethod("ssh_config");
    setTestResult(null);
    setTestError(null);
  }

  const canConnect =
    Boolean(host.trim() || (authMethod === "ssh_config" && hostAlias.trim())) &&
    validPort &&
    (authMethod === "ssh_config" || Boolean(username.trim())) &&
    (authMethod !== "key_path" || Boolean(keyPath.trim())) &&
    (authMethod !== "key_content" ||
      Boolean(privateKey.trim()) ||
      Boolean(projectId && initialConfig?.hasPrivateKey));

  async function handleTest() {
    if (!canConnect || testing) return;
    setTesting(true);
    setTestResult(null);
    setTestError(null);
    try {
      const result = await testSshConnection(buildInput(), projectId);
      setTestResult(result);
      if (result.ok && result.resolvedPath && !remotePath.trim()) {
        setRemotePath(result.resolvedPath);
      }
      if (!result.ok) {
        setTestError(result.error ?? t("projectDialog.ssh.testFailed"));
      }
    } catch (err) {
      setTestError(err instanceof Error ? err.message : String(err));
    } finally {
      setTesting(false);
    }
  }

  async function loadBrowse(targetPath?: string, hiddenOverride?: boolean) {
    if (!canConnect || browseLoading) return;
    setBrowsing(true);
    setBrowseLoading(true);
    setBrowseError(null);
    try {
      const data = await browseSshFolder(buildInput(""), {
        path: targetPath ?? (remotePath.trim() || undefined),
        showHidden: hiddenOverride ?? showHidden,
        projectId,
      });
      setBrowseData(data);
    } catch (err) {
      setBrowseError(err instanceof Error ? err.message : String(err));
    } finally {
      setBrowseLoading(false);
    }
  }

  async function handleConfirm() {
    if (!canConnect || !remotePath.trim() || submitting) return;
    setSubmitting(true);
    setTestError(null);
    try {
      const input = buildInput();
      const selection: SshFolderSelection = {
        ssh: input,
        displayName: formatDisplay(input, testResult?.ok ? testResult.resolvedPath ?? undefined : undefined),
        branch: testResult?.ok ? testResult.gitBranch : null,
      };
      await onSelect(selection);
      setPrivateKey("");
      setPassphrase("");
      onOpenChange(false);
    } catch (err) {
      setTestError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  }

  const authOptions: Array<{ value: SshAuthMethod; label: string; localOnly?: boolean }> = [
    { value: "key_path", label: t("projectDialog.ssh.authKeyPath"), localOnly: true },
    { value: "key_content", label: t("projectDialog.ssh.authKeyContent") },
    { value: "agent", label: t("projectDialog.ssh.authAgent"), localOnly: true },
    { value: "ssh_config", label: t("projectDialog.ssh.authSshConfig"), localOnly: true },
  ];

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="corner-squircle dialog-soft-surface max-h-[88vh] grid-cols-[minmax(0,1fr)] gap-4 overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 text-ui-19">
            <HugeiconsIcon
              icon={ComputerTerminal01Icon}
              strokeWidth={1.75}
              className="size-5 text-muted-foreground"
            />
            {t("projectDialog.ssh.title")}
          </DialogTitle>
          <DialogDescription className="text-ui-13 text-muted-foreground">
            {t("projectDialog.ssh.description")}
          </DialogDescription>
        </DialogHeader>

        {allowLocalConfig && (
          <section className="space-y-2 rounded-xl border border-border/70 bg-muted/25 p-3">
            <div className="flex items-center justify-between gap-2">
              <span className="text-ui-13 font-medium text-foreground">
                {t("projectDialog.ssh.localImportTitle")}
              </span>
              {loadingLocal && <Spinner className="size-3.5" />}
              {localConfig?.hasSshAgent && (
                <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 text-ui-11 text-emerald-700 dark:text-emerald-300">
                  {t("projectDialog.ssh.agentDetected")}
                </span>
              )}
            </div>
            {localError ? (
              <p className="text-ui-12 text-muted-foreground">{localError}</p>
            ) : localConfig && localConfig.hosts.length > 0 ? (
              <div className="flex max-h-28 flex-wrap gap-1.5 overflow-y-auto">
                {localConfig.hosts.map((entry) => (
                  <button
                    key={entry.alias}
                    type="button"
                    onClick={() => applyLocalHost(entry)}
                    className={cn(
                      "flex min-w-0 items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-left text-ui-12 transition-colors hover:bg-background",
                      authMethod === "ssh_config" && hostAlias === entry.alias
                        ? "border-[color-mix(in_oklab,var(--foreground)_calc(40%*var(--contrast-edge-gain,1)),transparent)] bg-background font-medium text-foreground"
                        : "border-border/70 text-muted-foreground",
                    )}
                    title={`${entry.username ? `${entry.username}@` : ""}${entry.host}:${entry.port}`}
                  >
                    <HugeiconsIcon icon={ComputerTerminal01Icon} strokeWidth={1.75} className="size-3.5 shrink-0" />
                    <span className="truncate font-mono">{entry.alias}</span>
                  </button>
                ))}
              </div>
            ) : !loadingLocal ? (
              <p className="text-ui-12 text-muted-foreground">
                {t("projectDialog.ssh.noLocalHosts")}
              </p>
            ) : null}
          </section>
        )}

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-[minmax(0,1fr)_5.5rem]">
          <label className="space-y-1">
            <span className="text-ui-12 font-medium text-foreground">
              {t("projectDialog.ssh.hostLabel")}
            </span>
            <Input
              value={host}
              onChange={(e) => setHost(e.target.value)}
              placeholder="192.168.0.10 / server.example.com"
              className="font-mono text-ui-13"
            />
          </label>
          <label className="space-y-1">
            <span className="text-ui-12 font-medium text-foreground">
              {t("projectDialog.ssh.portLabel")}
            </span>
            <Input
              value={port}
              onChange={(e) => setPort(e.target.value)}
              inputMode="numeric"
              placeholder="22"
              className="font-mono text-ui-13"
            />
          </label>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <label className="space-y-1">
            <span className="text-ui-12 font-medium text-foreground">
              {t("projectDialog.ssh.usernameLabel")}
            </span>
            <Input
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder={authMethod === "ssh_config" ? "(from ~/.ssh/config)" : "ubuntu"}
              className="font-mono text-ui-13"
            />
          </label>
          <label className="space-y-1">
            <span className="text-ui-12 font-medium text-foreground">
              {t("projectDialog.ssh.authMethodLabel")}
            </span>
            <div className="flex flex-wrap gap-1.5">
              {authOptions
                .filter((opt) => allowLocalConfig || !opt.localOnly)
                .map((opt) => (
                  <Button
                    key={opt.value}
                    type="button"
                    size="sm"
                    variant={authMethod === opt.value ? "dark" : "outline"}
                    className="h-8 text-ui-12"
                    onClick={() => setAuthMethod(opt.value)}
                  >
                    {opt.label}
                  </Button>
                ))}
            </div>
          </label>
        </div>

        {(authMethod === "key_path" || authMethod === "ssh_config") && (
          <div className="space-y-1.5">
            <label className="space-y-1">
              <span className="flex items-center gap-1.5 text-ui-12 font-medium text-foreground">
                <HugeiconsIcon icon={Key01Icon} strokeWidth={1.75} className="size-3.5 text-muted-foreground" />
                {t("projectDialog.ssh.keyPathLabel")}
              </span>
              <Input
                value={keyPath}
                onChange={(e) => setKeyPath(e.target.value)}
                placeholder="~/.ssh/id_ed25519"
                className="font-mono text-ui-13"
              />
            </label>
            {localConfig && localConfig.keyPaths.length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {localConfig.keyPaths.map((path) => (
                  <button
                    key={path}
                    type="button"
                    onClick={() => setKeyPath(path)}
                    className={cn(
                      "rounded-md border px-2 py-0.5 font-mono text-ui-11 transition-colors hover:bg-muted",
                      keyPath === path
                        ? "border-[color-mix(in_oklab,var(--foreground)_calc(40%*var(--contrast-edge-gain,1)),transparent)] bg-muted text-foreground"
                        : "border-border/70 text-muted-foreground",
                    )}
                  >
                    {path}
                  </button>
                ))}
              </div>
            )}
          </div>
        )}

        {authMethod === "key_content" && (
          <label className="space-y-1">
            <span className="flex items-center justify-between text-ui-12 font-medium text-foreground">
              <span className="flex items-center gap-1.5">
                <HugeiconsIcon icon={Key01Icon} strokeWidth={1.75} className="size-3.5 text-muted-foreground" />
                {t("projectDialog.ssh.privateKeyLabel")}
              </span>
              {projectId && initialConfig?.hasPrivateKey && !privateKey && (
                <span className="text-ui-11 text-emerald-600 dark:text-emerald-400">
                  {t("projectDialog.ssh.savedKeyActive")}
                </span>
              )}
            </span>
            <Textarea
              value={privateKey}
              onChange={(e) => setPrivateKey(e.target.value)}
              rows={4}
              spellCheck={false}
              placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
              className="resize-none rounded-xl font-mono text-ui-12"
            />
          </label>
        )}

        {authMethod !== "agent" && (
          <div className="space-y-1.5">
            <label className="space-y-1">
              <span className="flex items-center justify-between text-ui-12 font-medium text-foreground">
                <span>{t("projectDialog.ssh.passphraseLabel")}</span>
                {projectId && initialConfig?.hasPassphrase && !passphrase && !clearPassphrase && (
                  <span className="text-ui-11 text-emerald-600 dark:text-emerald-400">
                    {t("projectDialog.ssh.savedPassphraseActive")}
                  </span>
                )}
              </span>
              <Input
                type="password"
                value={passphrase}
                disabled={clearPassphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder={t("projectDialog.ssh.passphrasePlaceholder")}
                className="text-ui-13"
              />
            </label>
            {projectId && initialConfig?.hasPassphrase && (
              <label className="flex items-center gap-2 text-ui-12 text-muted-foreground">
                <Checkbox
                  checked={clearPassphrase}
                  onCheckedChange={(checked) => setClearPassphrase(checked === true)}
                />
                {t("projectDialog.ssh.clearPassphrase")}
              </label>
            )}
          </div>
        )}

        <div className="space-y-2">
          <label className="space-y-1">
            <span className="text-ui-12 font-medium text-foreground">
              {t("projectDialog.ssh.remotePathLabel")}
            </span>
            <div className="flex gap-2">
              <Input
                value={remotePath}
                onChange={(e) => setRemotePath(e.target.value)}
                placeholder="/home/user/project"
                className="min-w-0 flex-1 font-mono text-ui-13"
              />
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="shrink-0"
                disabled={!canConnect || browseLoading}
                onClick={() => void loadBrowse()}
              >
                {browseLoading ? (
                  <Spinner className="mr-1.5 size-3.5" />
                ) : (
                  <HugeiconsIcon icon={Folder02Icon} strokeWidth={1.75} className="mr-1.5 size-3.5" />
                )}
                {t("projectDialog.ssh.browseButton")}
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="shrink-0"
                disabled={!canConnect || testing}
                onClick={() => void handleTest()}
              >
                {testing && <Spinner className="mr-1.5 size-3.5" />}
                {t("projectDialog.ssh.testButton")}
              </Button>
            </div>
          </label>

          {testResult?.ok && (
            <div className="flex items-start gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-ui-12 text-emerald-700 dark:text-emerald-300">
              <HugeiconsIcon icon={CheckmarkCircle02Icon} strokeWidth={1.75} className="mt-0.5 size-4 shrink-0" />
              <div className="min-w-0 flex-1 space-y-0.5">
                <p className="font-medium">{t("projectDialog.ssh.testSuccess")}</p>
                <p className="truncate font-mono text-ui-11 opacity-90">
                  {testResult.resolvedPath}
                  {testResult.gitBranch ? ` (${testResult.gitBranch})` : ""}
                  {testResult.osName ? ` · ${testResult.osName}` : ""}
                  {testResult.writable === false ? ` · ${t("projectDialog.ssh.readOnly")}` : ""}
                </p>
              </div>
            </div>
          )}

          {testError && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-ui-12 text-amber-700 dark:text-amber-300"
            >
              <HugeiconsIcon icon={Alert02Icon} strokeWidth={1.75} className="mt-0.5 size-4 shrink-0" />
              <span className="min-w-0 flex-1 break-words">{testError}</span>
            </div>
          )}

          {browsing && (
            <div className="space-y-2 rounded-xl border border-border/80 bg-muted/20 p-2.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex min-w-0 items-center gap-1.5">
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-sm"
                    disabled={!browseData?.parent || browseLoading}
                    onClick={() => browseData?.parent && void loadBrowse(browseData.parent)}
                    aria-label={t("projectDialog.ssh.parentFolder")}
                  >
                    <HugeiconsIcon icon={ArrowLeft01Icon} strokeWidth={1.75} className="size-3.5" />
                  </Button>
                  <span className="truncate font-mono text-ui-12 text-foreground">
                    {browseData?.path ?? "…"}
                  </span>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  <label className="flex items-center gap-1.5 text-ui-11 text-muted-foreground">
                    <Checkbox
                      checked={showHidden}
                      onCheckedChange={(checked) => {
                        const next = checked === true;
                        setShowHidden(next);
                        void loadBrowse(browseData?.path, next);
                      }}
                    />
                    {t("projectDialog.ssh.showHidden")}
                  </label>
                  {browseData?.path && (
                    <Button
                      type="button"
                      size="sm"
                      variant="dark"
                      className="h-7 text-ui-11"
                      onClick={() => {
                        setRemotePath(browseData.path);
                        setBrowsing(false);
                      }}
                    >
                      {t("projectDialog.ssh.pickCurrent")}
                    </Button>
                  )}
                </div>
              </div>
              {browseError ? (
                <p className="px-1 text-ui-12 text-amber-600 dark:text-amber-400">
                  {browseError}
                </p>
              ) : browseLoading && !browseData ? (
                <div className="flex items-center justify-center py-6">
                  <Spinner className="size-4" />
                </div>
              ) : (
                <div className="max-h-48 space-y-0.5 overflow-y-auto">
                  {browseData && browseData.entries.length === 0 ? (
                    <p className="px-2 py-3 text-ui-12 text-muted-foreground">
                      {t("projectDialog.ssh.emptyDir")}
                    </p>
                  ) : (
                    browseData?.entries.map((entry) => {
                      const nextPath =
                        browseData.path === "/"
                          ? `/${entry.name}`
                          : `${browseData.path}/${entry.name}`;
                      return (
                        <button
                          key={entry.name}
                          type="button"
                          onClick={() => void loadBrowse(nextPath)}
                          className="flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-left text-ui-12 text-foreground transition-colors hover:bg-background"
                        >
                          <HugeiconsIcon
                            icon={Folder02Icon}
                            strokeWidth={1.75}
                            className="size-3.5 shrink-0 text-muted-foreground"
                          />
                          <span className="truncate font-mono">{entry.name}</span>
                        </button>
                      );
                    })
                  )}
                </div>
              )}
            </div>
          )}
        </div>

        <DialogFooter className="gap-2">
          <Button
            type="button"
            variant="ghost"
            disabled={submitting}
            onClick={() => onOpenChange(false)}
          >
            {t("common.cancel")}
          </Button>
          <Button
            type="button"
            variant="dark"
            disabled={!canConnect || !remotePath.trim() || submitting}
            onClick={() => void handleConfirm()}
          >
            {submitting && <Spinner className="mr-1.5 size-3.5" />}
            {t("projectDialog.ssh.confirm")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
