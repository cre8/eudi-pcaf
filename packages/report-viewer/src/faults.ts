// The FCAF description of a fault id, from the fault tables of @eudi-pcaf/core: the RP faults first, then the issuer
// faults of the points `wia`, `wia-pop`, `ka`, `proof`, the grant, session and credential request faults.
import { CREDENTIAL_REQUEST_FAULTS, faultInfo, grantFaultInfo, issuerFaultInfo, sessionFaultInfo } from '@eudi-pcaf/core';
import type { FaultSummary } from './types';

interface AnyFaultInfo {
  point: string;
  format?: string;
  target: string | null;
  text: string;
}

const LOOKUPS: ((id: string) => AnyFaultInfo)[] = [
  (id) => faultInfo(id as Parameters<typeof faultInfo>[0]),
  (id) => issuerFaultInfo(id as Parameters<typeof issuerFaultInfo>[0]),
  (id) => grantFaultInfo(id as Parameters<typeof grantFaultInfo>[0]),
  (id) => sessionFaultInfo(id as Parameters<typeof sessionFaultInfo>[0]),
  (id) => {
    // No lookup function is exported for these; read the table, which must not answer for inherited keys.
    if (!Object.hasOwn(CREDENTIAL_REQUEST_FAULTS, id)) throw new Error(`unknown credential request fault ${id}`);
    return CREDENTIAL_REQUEST_FAULTS[id as keyof typeof CREDENTIAL_REQUEST_FAULTS];
  },
];

/** The point, format, target check and FCAF text of a fault, or `undefined` for an id no table knows. */
export function faultSummary(id: string): FaultSummary | undefined {
  for (const lookup of LOOKUPS) {
    let info: AnyFaultInfo | undefined;
    try {
      info = lookup(id);
    } catch {
      continue;
    }
    if (!info) continue;
    return { point: info.point, ...(info.format !== undefined ? { format: info.format } : {}), target: info.target ?? null, text: info.text };
  }
  return undefined;
}

/** The fault ids of a step's `fault` field, which joins several with `, `. */
export const faultIds = (fault: string | null | undefined): string[] => (fault ? fault.split(', ').filter(Boolean) : []);
