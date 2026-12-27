import { enCore } from './en/core';
import { enMessaging } from './en/messaging';
import { enData } from './en/data';
import { enEnterprise } from './en/enterprise';
import { enOps } from './en/ops';
import { enPhase8 } from './en/phase8';
import { enPhase9 } from './en/phase9';

export const en = {
  ...enCore,
  ...enMessaging,
  ...enData,
  ...enEnterprise,
  ...enOps,
  ...enPhase8,
  ...enPhase9,
} as const;

export type LocaleDict = {
  [K in keyof typeof en]: { [P in keyof (typeof en)[K]]: string };
};
