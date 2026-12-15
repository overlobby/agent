import { SegmentedControl, type Theme } from '../ui/index.ts'
import { useUpdate } from '../api/queries.ts'
import type { Status, Update } from '../api/types.ts'
import { Button, Copy, Item, Spinner } from '../components/bits.tsx'
import { ReportBug } from '../components/ReportBug.tsx'
import { Group, Screen } from '../components/Shell.tsx'
import { useTheme } from '../theme.ts'
import { UPDATE_FAILED } from '../words.ts'

const THEMES: { value: Theme; label: string }[] = [
  { value: 'dark', label: 'Dark' },
  { value: 'light', label: 'Light' },
  { value: 'system', label: 'Match device' },
]

export function Settings({ status }: { status: Status }) {
  const [theme, setTheme] = useTheme()
  return (
    <Screen
      title="Settings"
      aside={
        <div>
          <ReportBug className="btn btn--plain" />
        </div>
      }
    >
      <Group title="General">
        <Item label="Theme">
          <SegmentedControl legend="Theme" hideLegend name="theme" value={theme} onChange={setTheme} options={THEMES} />
        </Item>
        {status.update.can_install ? <AutoUpdate update={status.update} /> : null}
        <Version version={status.this_pc.version} update={status.update} />
      </Group>
      <Group title="This computer">
        <Item label="Name">{status.this_pc.name || 'No name'}</Item>
        <Item label="Account">{status.setup.account ?? 'Paired'}</Item>
        <Item label="Fingerprint">{status.this_pc.fingerprint}</Item>
        <Item label="Settings file" hint="Restart after changes">
          <Copy className="path" value={status.this_pc.config_file} label="Copy file path" />
        </Item>
      </Group>
    </Screen>
  )
}

function AutoUpdate({ update }: { update: Update }) {
  const set = useUpdate()
  const on = set.isPending && 'auto' in set.variables ? set.variables.auto : update.auto
  return (
    <Item label="Auto-update" id="auto-update" hint={set.isError ? undefined : 'When nobody is playing'} action={set.isError ? <SaveFailed /> : undefined}>
      <input id="auto-update" type="checkbox" role="switch" className="switch" checked={on} disabled={set.isPending} onChange={(e) => set.mutate({ auto: e.target.checked })} />
    </Item>
  )
}

function Version({ version, update }: { version: string; update: Update }) {
  const set = useUpdate()
  const ready = update.ready
  if (update.can_install && ready) {
    const busy = update.installing || set.isPending
    // Not a check that failed before this update turned up.
    const failed = set.isError && set.variables !== undefined && 'install' in set.variables
    return (
      <Item
        label="Version"
        hint={update.error && !busy && !failed ? 'The update didn’t work. We’ll try again.' : undefined}
        action={
          busy ? (
            <span className="item__end" role="status">
              <Spinner /> Updating…
            </span>
          ) : (
            <span className="item__end">
              {failed ? (
                <span role="alert" className="item__hint is-bad">
                  {UPDATE_FAILED}
                </span>
              ) : null}
              <Button onClick={() => set.mutate({ install: true })}>Update to {ready}</Button>
            </span>
          )
        }
      >
        {version}
      </Item>
    )
  }
  const undone = update.undone ? `${update.undone} didn’t work here, so we put this one back` : undefined
  if (update.can_install) {
    const busy = update.checking || set.isPending
    const failed = set.isError || (set.isSuccess && update.error)
    return (
      <Item
        label="Version"
        action={
          <span className="item__end" role="status">
            {busy ? (
              <>
                <Spinner /> Checking…
              </>
            ) : (
              <>
                <span className="item__hint">{failed ? 'We couldn’t check. Try again.' : (undone ?? (set.isSuccess ? 'Up to date' : null))}</span>
                <Button onClick={() => set.mutate({ check: true })}>Check for updates</Button>
              </>
            )}
          </span>
        }
      >
        {version}
      </Item>
    )
  }
  const hint = ready ? `${ready} is out` : undone
  return (
    <Item label="Version" hint={hint}>
      {version}
    </Item>
  )
}

function SaveFailed() {
  return (
    <span role="alert" className="is-bad">
      This didn’t save. Try again.
    </span>
  )
}
