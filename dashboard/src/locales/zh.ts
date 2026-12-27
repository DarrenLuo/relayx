import type { LocaleDict } from './en';
import { zhCore } from './zh/core';
import { zhMessaging } from './zh/messaging';
import { zhData } from './zh/data';
import { zhEnterprise } from './zh/enterprise';
import { zhOps } from './zh/ops';
import { zhPhase8 } from './zh/phase8';
import { zhPhase9 } from './zh/phase9';

export const zh: LocaleDict = {
  ...zhCore,
  ...zhMessaging,
  ...zhData,
  ...zhEnterprise,
  ...zhOps,
  ...zhPhase8,
  ...zhPhase9,
};
