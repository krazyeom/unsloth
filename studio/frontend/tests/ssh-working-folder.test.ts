// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

import assert from "node:assert/strict";
import test from "node:test";

import { projectFolderState } from "../src/features/chat/utils/project-folder-state.ts";
import { readSrc } from "./helpers/kit.ts";

test("projectFolderState marks SSH remote folders as remote and keeps display label", () => {
  const state = projectFolderState({
    workingFolder: "ssh://ubuntu@10.0.0.5:2222/home/ubuntu/app",
    workingFolderStatus: "ok",
    workingFolderDisplay: "ubuntu@10.0.0.5:2222:/home/ubuntu/app",
    workingFolderBranch: "main",
    remoteConfig: {
      host: "10.0.0.5",
      port: 2222,
      username: "ubuntu",
      remotePath: "/home/ubuntu/app",
      authMethod: "key_path",
      keyPath: "~/.ssh/id_ed25519",
      hasPrivateKey: false,
      hasPassphrase: false,
    },
  });
  assert.equal(state.chosen, true);
  assert.equal(state.unavailable, false);
  assert.equal(state.isRemote, true);
  assert.equal(state.label, "ubuntu@10.0.0.5:2222:/home/ubuntu/app");
  assert.equal(state.branch, "main");
  assert.equal(state.problem, null);
});

test("working-folder-picker and dialogs wire SSH remote folder selection", () => {
  const picker = readSrc("features/chat/components/working-folder-picker.tsx");
  assert.match(picker, /SshFolderDialog/);
  assert.match(picker, /access\.sshLocalConfig/);
  assert.match(picker, /sshAvailable/);

  const createDialog = readSrc("features/chat/components/new-project-dialog.tsx");
  assert.match(createDialog, /setChatProjectWorkingFolderSsh\(/);
  assert.match(createDialog, /if \(sshFolder\)/);

  const editDialog = readSrc("features/chat/components/edit-project-dialog.tsx");
  assert.match(editDialog, /setChatProjectWorkingFolderSsh\(/);
  assert.match(editDialog, /remoteConfig=\{saved\.remoteConfig \?\? null\}/);

  const api = readSrc("features/chat/api/chat-api.ts");
  assert.match(api, /\/api\/chat\/ssh\/local-config/);
  assert.match(api, /\/api\/chat\/ssh\/test/);
  assert.match(api, /\/api\/chat\/ssh\/browse/);
});
