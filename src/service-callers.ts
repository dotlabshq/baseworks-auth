/**
 * Which services may call a receiver's action as themselves (workspace ADR 0013
 * D6), decided by the receiver locally from its own manifest, with no call to
 * org-service. `@baseworks/auth/service-callers`.
 *
 * Each action in the manifest a service registers with org-service may name
 * the services that may call it with their own token:
 *
 *   export const PAY_ACTIONS = {
 *     'payment.read':   { min_role: 'viewer', access: 'read', services: ['stripe', 'product'] },
 *     'payment.charge': { min_role: 'member', access: 'write', services: ['stripe'] },
 *   }
 *   const callers = serviceCallers({ service: 'pay', actions: PAY_ACTIONS })
 *   // in the route gate, for a `type: service` caller:
 *   const d = callers.check({ caller: principal.id, action, route: `${c.req.method} ${c.req.path}`, org_id })
 *   if (!d.allowed) return c.json(SERVICE_NOT_ALLOWED(action), 403)
 *
 * **A name matches a caller** (its token's `sub`, the client id at auth) when it
 * is the same, when the caller is the name with `-service` added (`stripe` lists
 * a client that signs as `stripe-service`), or when the realm maps it in
 * `SERVICE_CALLERS=<name>:<client id>,…` (client ids differ between realms; the
 * same rule as billing's `BILLING_PROVIDER_SERVICES`). The variable has one
 * name in every service: it says what the realm's clients are called, which
 * is the same fact for every receiver.
 *
 * **`product`** is not a service but a role: "the realm's product backend"
 * (driptab's api, tallyroll's, …). A baseworks manifest never names a product;
 * it names `product`, and the realm says which clients that is:
 * `SERVICE_CALLERS=product:driptab` (several products: repeat the entry). It
 * matches **only** through that mapping: not a client literally called
 * `product`, not `product-service`. A realm with no mapping gets the stage 1
 * log line for its product's calls, and a refusal under enforcement.
 *
 * **Stage 1** (minor releases): a call the manifest would refuse is allowed and
 * logged as one JSON line, `event: service_call_not_listed`, so the real list of
 * callers is seen before anything is refused. `ENFORCE_SERVICE_ACTIONS=1` makes
 * it a refusal (stage 2 makes that the default). Both variables are read on each
 * check, so a test or an operator can change them without a restart.
 *
 * Rules about data (only a service may assert a provider's outcome, and so on)
 * stay in the receiver's routes: this only says whether the caller may reach
 * the action at all.
 */

type Env = Record<string, string | undefined>

/** An action as the manifest declares it: a least role alone (`"admin"`), or an object that may carry `services`. */
export type ManifestAction = string | { readonly services?: readonly string[]; readonly [field: string]: unknown }

export interface ServiceCallCheck {
  /** The caller's `sub`: the client id it signed in to auth with. */
  caller: string
  action: string
  /** `METHOD path`, for the log line. */
  route: string
  /** The organization the call names, for the log line. */
  org_id?: string | undefined
}

export interface ServiceCallDecision {
  allowed: boolean
  /** Whether the manifest names this caller for the action. */
  listed: boolean
  /** Whether `ENFORCE_SERVICE_ACTIONS=1` was set when this was decided. */
  enforced: boolean
}

export interface ServiceCallers {
  /** The services an action names (empty for an action that names none, or one not in the manifest). */
  named(action: string): readonly string[]
  /** Whether `caller` is one of `names`, by the matching rule above. */
  matches(caller: string, names: readonly string[]): boolean
  /** The decision for one call, logged when the manifest would refuse it. */
  check(call: ServiceCallCheck): ServiceCallDecision
}

/** The role name for the realm's product backends. Matches only the client ids `SERVICE_CALLERS` maps to it. */
export const PRODUCT_CALLER = 'product'

/** The body of the refusal, the same in every service: `403`, and org-service's reason name. */
export function serviceNotAllowed(action: string): { error: 'forbidden'; reason: 'service_not_allowed'; permission: string; message: string } {
  return { error: 'forbidden', reason: 'service_not_allowed', permission: action, message: `This service may not call ${action} as itself` }
}

/** `SERVICE_CALLERS=stripe:stripe-prod,driptab:driptab-shop` → the client ids each name also covers. */
export function serviceCallerAliases(env: Env = process.env): Map<string, string[]> {
  const out = new Map<string, string[]>()
  for (const entry of (env['SERVICE_CALLERS'] ?? '').split(',')) {
    const [name, id, ...rest] = entry.split(':').map((p) => p.trim())
    if (!name || !id || rest.length) continue
    out.set(name, [...(out.get(name) ?? []), id])
  }
  return out
}

/** Whether `ENFORCE_SERVICE_ACTIONS` says to refuse. Only `1` does; anything else leaves stage 1 behaviour. */
export function enforcesServiceActions(env: Env = process.env): boolean {
  return (env['ENFORCE_SERVICE_ACTIONS'] ?? '').trim() === '1'
}

export function serviceCallers(opts: {
  /** The receiver's name, for the log line. */
  service: string
  actions: Readonly<Record<string, ManifestAction>>
  env?: Env
  /** Where the line goes. Default `console.warn`. */
  log?: (line: string) => void
}): ServiceCallers {
  const env = opts.env ?? process.env
  const log = opts.log ?? ((l: string) => console.warn(l))

  const named = (action: string): readonly string[] => {
    const spec = opts.actions[action]
    return spec && typeof spec === 'object' && Array.isArray(spec.services) ? spec.services : []
  }
  const matches = (caller: string, names: readonly string[]): boolean => {
    if (!caller) return false
    const aliases = serviceCallerAliases(env)
    return names.some((n) => (aliases.get(n) ?? []).includes(caller)
      // a role is only what the realm maps to it; a service name is also itself and itself with -service
      || (n !== PRODUCT_CALLER && (caller === n || caller === `${n}-service`)))
  }

  return {
    named,
    matches,
    check(call) {
      const listed = matches(call.caller, named(call.action))
      const enforced = enforcesServiceActions(env)
      if (!listed) {
        log(JSON.stringify({
          level: 'warn', event: 'service_call_not_listed', service: opts.service,
          caller: call.caller, action: call.action, route: call.route,
          ...(call.org_id ? { org_id: call.org_id } : {}),
          enforced,
        }))
      }
      return { allowed: listed || !enforced, listed, enforced }
    },
  }
}
