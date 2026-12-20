// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

import { Button } from "@/components/ui/button";
import { useIsAccountOwner } from "@/features/auth";
import { useT } from "@/i18n";
import {
  type NativeDocumentFolderSelection,
  pickNativeDocumentFolder,
  useNativePathLeasesSupported,
} from "@/features/native-intents";
import { isTauri } from "@/lib/api-base";
import { Copy01Icon } from "@/lib/copy-icon";
import { copyToClipboard } from "@/lib/copy-to-clipboard";
import { toast } from "@/lib/toast";
import { cn } from "@/lib/utils";
import {
  FOLDER_CARD_CLASS,
  FOLDER_ROW_CLASS,
} from "@/features/rag/components/linked-folders-manager";
import { Folder02Icon } from "@/lib/folder-icons";
import { Alert02Icon, ComputerTerminal01Icon, GitBranchIcon } from "@hugeicons/core-free-icons";
import { HugeiconsIcon } from "@hugeicons/react";
import { Suspense, lazy, useEffect, useRef, useState } from "react";
import { type ProjectFolderAccess, getProjectFolderAccess } from "../api/chat-api";
import type { SshWorkingFolderConfig } from "../types";
import type { SshFolderSelection } from "./ssh-folder-dialog";

const FolderBrowser = lazy(() =>
  import(
    "@/features/model-picker/components/model-selector/folder-browser"
  ).then((module) => ({ default: module.FolderBrowser })),
);

const SshFolderDialog = lazy(() =>
  import("./ssh-folder-dialog").then((module) => ({
    default: module.SshFolderDialog,
  })),
);

export type ServerFolderSelection = { serverPath: string; displayName: string };
export type { SshFolderSelection };
export type WorkingFolderSelection =
  | NativeDocumentFolderSelection
  | ServerFolderSelection
  | SshFolderSelection;

let folderAccessPromise: Promise<ProjectFolderAccess> | null = null;

function useProjectFolderAccess(enabled: boolean): ProjectFolderAccess {
  const [access, setAccess] = useState<ProjectFolderAccess>({
    serverPath: false,
    ssh: false,
    sshLocalConfig: false,
  });
  useEffect(() => {
    if (!enabled) return;
    let live = true;
    folderAccessPromise ??= getProjectFolderAccess().catch(() => {
      folderAccessPromise = null;
      return { serverPath: false, ssh: false, sshLocalConfig: false };
    });
    void folderAccessPromise.then((value) => {
      if (live) setAccess(value);
    });
    return () => {
      live = false;
    };
  }, [enabled]);
  return enabled ? access : { serverPath: false, ssh: false, sshLocalConfig: false };
}

function useServerFolderPick(enabled: boolean): boolean {
  return useProjectFolderAccess(enabled).serverPath;
}

export type WorkingFolderDetail = {
  path?: string | null;
  branch?: string | null;
  problem?: string | null;
  isRemote?: boolean;
};

export function WorkingFolderPicker({
  value,
  onChange,
  disabled,
  needsReselect = false,
  onPendingChange,
  detail,
  projectId,
  remoteConfig,
}: {
  value: string | null;
  onChange: (value: WorkingFolderSelection | null) => void | Promise<void>;
  disabled?: boolean;
  needsReselect?: boolean;
  onPendingChange?: (pending: boolean) => void;
  detail?: WorkingFolderDetail;
  projectId?: string | null;
  remoteConfig?: SshWorkingFolderConfig | null;
}) {
  const t = useT();
  const isOwner = useIsAccountOwner();
  const supported = useNativePathLeasesSupported();
  const mounted = useRef(true);
  const pending = useRef(false);
  const [picking, setPicking] = useState(false);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  const native = isTauri && supported && isOwner;
  const browse = useServerFolderPick(!isTauri && isOwner);
  const access = useProjectFolderAccess(isOwner);
  const sshAvailable = isOwner && access.ssh;
  const available = native || browse;
  const [browsing, setBrowsing] = useState(false);
  const [sshOpen, setSshOpen] = useState(false);

  async function change(
    choose: boolean,
    picked?: ServerFolderSelection | SshFolderSelection,
  ) {
    if ((choose && !available && !picked) || disabled || pending.current) return;
    if (choose && !native && !picked) {
      setBrowsing(true);
      return;
    }
    pending.current = true;
    setPicking(true);
    onPendingChange?.(true);
    try {
      const selected = !choose
        ? null
        : (picked ?? (await pickNativeDocumentFolder()));
      if (mounted.current && (!choose || selected)) await onChange(selected);
    } catch (error) {
      if (mounted.current) {
        toast.error(t("projectDialog.workingFolder.changeFailed"), {
          description: error instanceof Error ? error.message : String(error),
        });
      }
    } finally {
      pending.current = false;
      if (mounted.current) {
        setPicking(false);
        onPendingChange?.(false);
      }
    }
  }

  const chosen = Boolean(value);
  const problem = detail?.problem && !needsReselect ? detail.problem : null;

  return (
    <section className="min-w-0 space-y-2" aria-label={t("projectDialog.workingFolder.title")}
    >
      <h3 className="text-ui-15 font-medium text-foreground">
        {t("projectDialog.workingFolder.title")}
      </h3>
      <p className="text-ui-13 text-muted-foreground">
        {t("projectDialog.workingFolder.description")}
      </p>
      <div
        className={cn(FOLDER_CARD_CLASS, problem && "border-amber-500/60")}
        data-folder-problem={problem ? "true" : undefined}
      >
        <div className={FOLDER_ROW_CLASS}>
          <HugeiconsIcon
            icon={
              problem
                ? Alert02Icon
                : chosen && detail?.isRemote
                  ? ComputerTerminal01Icon
                  : Folder02Icon
            }
            strokeWidth={1.75}
            className={cn(
              "size-4 shrink-0",
              problem
                ? "text-amber-600 dark:text-amber-400"
                : "text-muted-foreground",
            )}
          />
          <div className="flex min-w-0 flex-1 flex-col">
            <span
              className={cn(
                "truncate text-left text-sm",
                chosen && detail?.path && "font-mono text-ui-13",
              )}
              title={detail?.path ?? value ?? undefined}
              dir={chosen && detail?.path ? "rtl" : undefined}
            >
              <bdi dir="ltr">{value ?? t("projectDialog.workingFolder.managedFolder")}</bdi>
            </span>
            {problem ? (
              <span
                className="text-ui-12 text-amber-600 dark:text-amber-400"
                role="alert"
              >
                {problem}
              </span>
            ) : (
              <span className="truncate text-ui-12 text-muted-foreground">
                {chosen
                  ? detail?.isRemote
                    ? t("projectDialog.workingFolder.sshHint")
                    : t("projectDialog.workingFolder.chosenHint")
                  : t("projectDialog.workingFolder.managedHint")}
              </span>
            )}
          </div>
          {chosen && detail?.branch && (
            <span
              className="hidden max-w-32 min-w-0 shrink-0 items-center gap-1 text-muted-foreground sm:flex"
              title={t("projectDialog.workingFolder.branch", {
                name: detail.branch,
              })}
            >
              <HugeiconsIcon
                icon={GitBranchIcon}
                strokeWidth={1.75}
                className="size-3 shrink-0"
              />
              <span className="truncate font-mono text-ui-12">
                {detail.branch}
              </span>
            </span>
          )}
          {chosen && detail?.path && (
            <Button
              type="button"
              variant="ghost"
              size="icon-sm"
              className="shrink-0 rounded-full"
              aria-label={t("projectDialog.workingFolder.copyPath")}
              title={t("projectDialog.workingFolder.copyPath")}
              onClick={() => {
                const path = detail.path;
                if (!path) return;
                void copyToClipboard(path).then((copied) => {
                  if (copied)
                    toast.success(t("projectDialog.workingFolder.pathCopied"));
                  else
                    toast.error(t("projectDialog.workingFolder.copyFailed"));
                });
              }}
            >
              <HugeiconsIcon
                icon={Copy01Icon}
                strokeWidth={1.75}
                className="size-3.5"
              />
            </Button>
          )}
        </div>
        <div
          className={cn(FOLDER_ROW_CLASS, "flex-wrap justify-end gap-2 py-2")}
        >
          {value && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="shrink-0"
              disabled={disabled || picking}
              onClick={() => void change(false)}
            >
              {t("projectDialog.workingFolder.useManaged")}
            </Button>
          )}
          {sshAvailable && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="shrink-0"
              disabled={disabled || picking}
              onClick={() => setSshOpen(true)}
            >
              <HugeiconsIcon
                icon={ComputerTerminal01Icon}
                strokeWidth={1.75}
                className="mr-1.5 size-3.5"
              />
              {detail?.isRemote
                ? t("projectDialog.workingFolder.sshEdit")
                : t("projectDialog.workingFolder.sshAdd")}
            </Button>
          )}
          <Button
            type="button"
            variant="dark"
            size="sm"
            className="shrink-0"
            disabled={!available || disabled || picking}
            onClick={() => void change(true)}
          >
            {picking
              ? t("projectDialog.workingFolder.choosing")
              : value
                ? t("projectDialog.workingFolder.change")
                : t("projectDialog.workingFolder.choose")}
          </Button>
        </div>
      </div>
      {(needsReselect || (!available && !sshAvailable)) && (
        <p
          className="px-1 text-ui-11 text-muted-foreground"
          role={needsReselect ? "alert" : undefined}
        >
          {needsReselect
            ? t("projectDialog.workingFolder.reselect")
            : !isTauri
              ? isOwner
                ? t("projectDialog.workingFolder.remoteHint")
                : t("projectDialog.workingFolder.ownerOnly")
              : !isOwner
                ? t("projectDialog.workingFolder.ownerOnly")
                : t("projectDialog.workingFolder.unavailable")}
        </p>
      )}
      {browsing && (
        <Suspense fallback={null}>
          <FolderBrowser
            open={true}
            onOpenChange={setBrowsing}
            onSelect={(path) =>
              void change(true, {
                serverPath: path,
                displayName:
                  path
                    .replace(/[\\/]+$/, "")
                    .split(/[\\/]/)
                    .pop() || path,
              })
            }
            initialPath={(value && detail?.path) || undefined}
            title={t("projectDialog.workingFolder.browserTitle")}
            description={t("projectDialog.workingFolder.browserDescription")}
            confirmLabel={t("projectDialog.workingFolder.browserConfirm")}
            showModelHints={false}
          />
        </Suspense>
      )}
      {sshOpen && (
        <Suspense fallback={null}>
          <SshFolderDialog
            open={true}
            onOpenChange={setSshOpen}
            projectId={projectId}
            initialConfig={remoteConfig}
            allowLocalConfig={access.sshLocalConfig}
            onSelect={async (selection) => {
              await change(true, selection);
            }}
          />
        </Suspense>
      )}
    </section>
  );
}
