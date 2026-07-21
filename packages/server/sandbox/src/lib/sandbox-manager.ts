import { isNil, tryCatch } from '@activepieces/core-utils'
import { type ApLogger } from '@activepieces/server-utils'
import { ApEnvironment, ExecutionMode, NetworkMode } from '@activepieces/shared'
import { createSandboxForJob, isIsolateMode } from './create-sandbox-for-job'
import { createEgressNetns, EgressNetns } from './sandbox/netns'
import { EgressInfo, Sandbox, SandboxLogger, SandboxStartOptions } from './sandbox/types'
import { SandboxSettings } from './types'

export function createSandboxManager({ boxId, basePath, getSettings, internalApiUrl }: { boxId: number, basePath: string, getSettings: () => SandboxSettings, internalApiUrl?: string }): SandboxManager {
    let currentSandbox: Sandbox | null = null
    // The promise of any start() currently in flight. shutdown() awaits it before tearing the egress
    // netns down, so the namespace is never destroyed mid-startup (which would spawn `ip netns exec`
    // into a deleted namespace) and the child is always killed by invalidate before the netns goes away.
    let currentStart: Promise<void> | null = null
    // The egress netns is a per-box resource created once (lazily, on the first isolate+STRICT start)
    // and reused across jobs — it must outlive the per-job sandbox churn (untrusted modes rebuild the
    // sandbox every job), so it is owned here and only torn down on manager shutdown. Its lifecycle is
    // tracked by the creation PROMISE (not the resolved handle) so a teardown racing an in-flight
    // create still awaits and destroys it, rather than leaking the netns/veth/NAT/firewall rules.
    let egressPromise: Promise<EgressNetns> | null = null

    async function getEgress(log: SandboxLogger): Promise<EgressInfo | null> {
        const settings = getSettings()
        const strictIsolate = isIsolateMode(settings.EXECUTION_MODE as ExecutionMode) && settings.NETWORK_MODE === NetworkMode.STRICT
        if (!strictIsolate) {
            return null
        }
        if (isNil(egressPromise)) {
            egressPromise = createEgressNetns({ log, boxId, internalApiUrl, allowList: settings.SSRF_ALLOW_LIST })
                .catch((err) => {
                    egressPromise = null
                    throw err
                })
        }
        const handle = await egressPromise
        return { netnsName: handle.netnsName, gatewayHost: handle.gatewayHost, callbackApiUrl: handle.callbackApiUrl }
    }

    async function teardownEgress(log: ApLogger): Promise<void> {
        if (isNil(egressPromise)) {
            return
        }
        // Capture and clear first so a create still in flight is AWAITED here (not skipped, which
        // would let it complete after shutdown and leak the netns/veth/NAT/firewall). If the create
        // rejected, it already rolled itself back, so there is nothing to destroy.
        const pending = egressPromise
        egressPromise = null
        const { data: handle, error } = await tryCatch(() => pending)
        if (!isNil(error) || isNil(handle)) {
            return
        }
        await handle.destroy()
        log.info({ boxId }, 'Egress network namespace destroyed')
    }

    function trackStart(sandbox: Sandbox): Sandbox {
        return {
            ...sandbox,
            start: (startOptions: SandboxStartOptions) => {
                const pending = sandbox.start(startOptions)
                currentStart = pending
                void pending.catch(() => undefined).finally(() => {
                    if (currentStart === pending) {
                        currentStart = null
                    }
                })
                return pending
            },
        }
    }

    return {
        acquire(params: { log: ApLogger }): Sandbox {
            if (canReuseSandbox(getSettings) && currentSandbox && currentSandbox.isReady()) {
                return currentSandbox
            }
            if (currentSandbox) {
                params.log.info('Sandbox not ready or not reusable, creating fresh one')
                currentSandbox.shutdown().catch((err) =>
                    params.log.error({ error: err }, 'Error shutting down previous sandbox'),
                )
            }
            currentSandbox = trackStart(createSandboxForJob({ ...params, boxId, reusable: canReuseSandbox(getSettings), basePath, getSettings, getEgress }))
            return currentSandbox
        },
        async invalidate(log: ApLogger): Promise<void> {
            if (currentSandbox) {
                log.info('Invalidating sandbox')
                const sb = currentSandbox
                currentSandbox = null
                await sb.shutdown()
            }
        },
        async release(log: ApLogger): Promise<void> {
            if (!canReuseSandbox(getSettings)) {
                await this.invalidate(log)
            }
        },
        async shutdown(log: ApLogger): Promise<void> {
            // Wait for an in-flight start() to settle first: it keeps the netns alive while it spawns,
            // then invalidate() kills the child, then teardownEgress() destroys the netns — in that
            // order, so we never yank the namespace out from under a starting sandbox.
            const pendingStart = currentStart
            if (!isNil(pendingStart)) {
                await tryCatch(() => pendingStart)
            }
            await this.invalidate(log)
            await teardownEgress(log)
        },
        getActiveSandbox(): ActiveSandboxInfo | null {
            if (isNil(currentSandbox) || !currentSandbox.isReady()) {
                return null
            }
            const pid = currentSandbox.getPid()
            if (isNil(pid)) {
                return null
            }
            return {
                sandboxId: currentSandbox.id,
                boxId,
                pid,
                busy: currentSandbox.isBusy(),
            }
        },
    }
}

function canReuseSandbox(getSettings: () => SandboxSettings): boolean {
    const settings = getSettings()
    if (!isNil(settings.REUSE_SANDBOX)) {
        return settings.REUSE_SANDBOX === 'true'
    }
    if (settings.ENVIRONMENT === ApEnvironment.DEVELOPMENT) {
        return true
    }
    const trustedModes = [ExecutionMode.SANDBOX_CODE_ONLY, ExecutionMode.UNSANDBOXED]
    if (trustedModes.includes(settings.EXECUTION_MODE as ExecutionMode)) {
        return true
    }
    return false
}

export type ActiveSandboxInfo = {
    sandboxId: string
    boxId: number
    pid: number
    busy: boolean
}

export type SandboxManager = {
    acquire(params: { log: ApLogger }): Sandbox
    invalidate(log: ApLogger): Promise<void>
    release(log: ApLogger): Promise<void>
    shutdown(log: ApLogger): Promise<void>
    getActiveSandbox(): ActiveSandboxInfo | null
}
