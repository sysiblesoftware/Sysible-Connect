import React, { useEffect, useRef, useState } from 'react'
import { api, apiUrl, BASE } from './api.js'
import Terminal from './Terminal.jsx'
import Logo from './Logo.jsx'
import { IconSplitRight, IconSplitDown, IconPopout, IconClose, IconSave, IconSun, IconMoon } from './icons.jsx'
import { getTheme, toggleTheme, onThemeChange } from './theme.js'
import { leaf, splitLeaf, closeLeaf, setRatio, firstLeafId, layout, dropTarget } from './layout.js'

// Sidebar host list. A three-host fleet fits on screen; a three-hundred-host one
// does not, and a flat list of it cannot be worked with — so environments fold,
// the fold is remembered, a filter appears once scanning stops working, and a
// large fleet arrives folded rather than as a wall of rows.
const CLOSED_ENVS_KEY = 'sysible-connect-closed-envs'
const FILTER_HOSTS_FROM = 8
const AUTO_COLLAPSE_HOSTS = 25
// How often Connect re-mirrors the Controller's fleet while the page is open.
// Reported as "I shouldn't have sync the hosts on connect with the controller it
// should automatically do it": enrolling a host on the Controller has to make it
// appear HERE, without a button and without a reload. A minute is well inside
// the time it takes to enrol a host and go looking for it, and it is two cheap
// reads of a Controller that is usually on the same machine.
const FLEET_REFRESH_MS = 60000
// How long one sync may hold the in-flight guard below before a later tick is
// allowed past it. api() puts no deadline on a fetch, so a Controller that
// accepts the connection and then never answers leaves the promise pending --
// .finally() never runs, and the guard would block every refresh for as long as
// the browser keeps that socket open. A Controller failing TLS and hanging is
// exactly the state this refresh exists for, so the guard must not be able to
// outlive it. Longer than one interval: a real sync of a large fleet is allowed
// to take more than a tick before it is treated as wedged.
const FLEET_STUCK_MS = 90000

let _ws = 0
const newWorkspace = (spec) => {
  const n = ++_ws                    // 1, 2, 3 … (pre-increment: the first is "Workspace 1")
  // A workspace opens BLANK — no automatic local terminal. Drag a host onto it (or
  // use ＋ Local shell) to open one. Pass a spec only to seed one deliberately.
  const root = spec ? leaf(spec) : null
  return { id: 'ws' + n, name: 'Workspace ' + n, root, active: root ? root.id : null }
}


// WHICH CONNECT THIS IS. The /version endpoint has existed since the consoles
// were made to say which build they are; nothing in this UI ever asked it, so
// Connect alone stayed silent while SLEP and the Controller both answered. The
// test that was supposed to cover this checked the Dockerfile and build_info
// and never that an SPA RENDERS the result — the same "present in the source is
// not the same as reached" gap that has bitten this codebase repeatedly.
function BuildChip({ build }) {
  if (!build) return null
  if (build.unreachable) {
    return <div className="build-chip" title="Could not read this instance's build.">build unknown</div>
  }
  const label = build.rev ? `build ${build.rev}`
    : build.commit_short ? `source ${build.commit_short}${build.dirty ? '+' : ''}`
    : 'version unknown'
  const lines = [
    build.rev ? `Built from ${build.rev}` : null,
    build.commit_short ? `Checkout ${build.commit_short}${build.branch ? ` on ${build.branch}` : ''}${build.dirty ? ' (uncommitted changes)' : ''}` : null,
    !build.rev && !build.commit_short ? 'This image was built without a revision, so it cannot say which commit it is running.' : null,
    build.host ? `Host ${build.host} (pid ${build.pid})` : null,
    build.restart_needed ? 'The code on disk has moved since this process started — it was pulled here but never restarted.' : null,
  ].filter(Boolean)
  return (
    <div className={'build-chip' + (build.restart_needed ? ' stale' : '')} title={lines.join('\n')}>
      {build.restart_needed ? '\u25B2 ' : ''}{label}
    </div>
  )
}

export default function Workspace({ me, onLogout }) {
  const [build, setBuild] = useState(null)
  useEffect(() => { api('version').then(setBuild).catch(() => setBuild({ unreachable: true })) }, [])

  const [spaces, setSpaces] = useState(() => [newWorkspace()])
  const [cur, setCur] = useState(0)
  const [hosts, setHosts] = useState([])
  const [hostFilter, setHostFilter] = useState('')
  const [closedEnvs, setClosedEnvs] = useState(() => {
    try { const v = JSON.parse(localStorage.getItem(CLOSED_ENVS_KEY) || '[]'); return new Set(Array.isArray(v) ? v : []) }
    catch { return new Set() }
  })
  const [adding, setAdding] = useState(false)
  const [ctrl, setCtrl] = useState({ connected: false })
  const [ctrlForm, setCtrlForm] = useState(false)
  const [syncing, setSyncing] = useState(false)
  const [ping, setPing] = useState({})        // host name -> {reachable, ms, detail}
  const [pinging, setPinging] = useState(false)
  const [fleet, setFleet] = useState(null)    // {label, loading} | {label, results}
  const [filesFor, setFilesFor] = useState(null)   // host name whose Files modal is open
  const [theme, setTheme] = useState(getTheme())
  // Another console changed it: the colours have already flipped, so this is
  // only here to stop the icon claiming otherwise.
  useEffect(() => onThemeChange(setTheme), [])
  const [sudoOpen, setSudoOpen] = useState(false)
  const [sudoSet, setSudoSet] = useState(false)   // whether a sudo password is stored
  useEffect(() => {
    // Status only. The API deliberately has no way to read the password back.
    api('sudo').then((d) => setSudoSet(!!d.set)).catch(() => setSudoSet(false))
  }, [])
  const stageRef = useRef(null)
  const dragRef = useRef(null)   // { spaceIdx, splitId, dir }

  const loadHosts = () => api('hosts').then((d) => setHosts(d.hosts || [])).catch(() => {})
  // First sight of a large fleet: start folded. Only when the operator has no
  // stored preference — once they have folded anything, that choice wins.
  const autoFolded = useRef(false)
  useEffect(() => {
    if (autoFolded.current || !hosts.length) return
    autoFolded.current = true
    try { if (localStorage.getItem(CLOSED_ENVS_KEY)) return } catch { return }
    const envs = new Set(hosts.map((h) => h.environment || 'Unassigned'))
    if (hosts.length > AUTO_COLLAPSE_HOSTS && envs.size > 1) setClosedEnvs(envs)
  }, [hosts])
  const loadCtrl = () => api('controller').then(setCtrl).catch(() => {})
  const [syncNote, setSyncNote] = useState('')
  // ONE definition of "mirror the Controller now", shared by the first load, the
  // timer below and the Sync button. That sentence used to be a comment and not
  // a fact: the button called a second implementation of its own, so the two
  // knew nothing about each other.
  //
  // A sync is a WRITE. It makes the Controller fetch its entire fleet over HTTPS
  // and import it. Two at once is not untidiness:
  //
  //   * the timer had no guard against ITSELF, so against a slow Controller a
  //     second sync started before the first returned, then a third -- and the
  //     pile-up makes the Controller it is waiting on slower still. A Controller
  //     failing TLS and timing out is exactly when this fires.
  //   * responses could land out of order, so a stale failure overwrote a fresh
  //     success and the sidebar read "The Controller sync failed." after one
  //     that had just worked.
  //
  // So: one in flight at a time whichever path asked, and a response that has
  // been superseded updates nothing.
  const fleetInFlight = useRef(false)
  const fleetStarted = useRef(0)
  const fleetSeq = useRef(0)
  const refreshFleet = () => {
    if (fleetInFlight.current && Date.now() - fleetStarted.current < FLEET_STUCK_MS) {
      return Promise.resolve({ skipped: true })
    }
    fleetInFlight.current = true
    fleetStarted.current = Date.now()
    const seq = ++fleetSeq.current
    return api('controller/sync', { method: 'POST' })
      .then((d) => {
        if (seq === fleetSeq.current) { setSyncNote(((d && d.notes) || []).join(' ')); loadHosts() }
        return { data: d }
      })
      // Quiet, but never silent: an alert on a timer would be intolerable, and
      // saying nothing is what left "connect still isn't showing the hosts"
      // unanswerable for two rounds. Returned rather than rethrown -- the timer
      // calls this with no catch, and an unhandled rejection every 60 seconds is
      // its own bug.
      .catch((e) => {
        if (seq === fleetSeq.current) setSyncNote(e.message || 'The Controller sync failed.')
        return { error: e }
      })
      // Only the NEWEST request releases the guard. A wedged one that settles
      // late must not clear the flag for the request that replaced it, or the
      // pile-up this guard exists to stop comes back two at a time.
      .finally(() => { if (seq === fleetSeq.current) fleetInFlight.current = false })
  }
  useEffect(() => {
    loadHosts()
    // Pull the Controller's fleet once, quietly, so hosts appear on their own --
    // like when Connect was part of the Controller.
    //
    // THIS USED TO READ `s.connected && s.sso`, and the && s.sso was the bug.
    // Only an SSO auto-attach ever refreshed itself; a Controller attached by
    // hand (username/password, which is what sets run_as) imported its fleet
    // ONCE, at connect time, and never again. Enrol a host afterwards -- the
    // normal order -- and Connect showed "No hosts yet." beside a Controller
    // reporting five agents, for ever. Reported twice, the second time as
    // "connect still isn't showing the hosts".
    //
    // A Controller-sourced host is a MIRROR of the Controller's fleet, not a
    // list anyone curates here, so keeping it in step is the whole job. The
    // attach mode decides how the call is authenticated; it has nothing to say
    // about whether the fleet should be current.
    api('controller').then((s) => {
      setCtrl(s)
      if (!(s && s.connected)) return
      refreshFleet()
    }).catch(() => {})
  }, [])

  // ...and keep it current while the page stays open. The first load alone still
  // leaves a fleet that goes stale the moment a host is enrolled, which is the
  // same complaint one reload later.
  useEffect(() => {
    if (!ctrl.connected) return undefined
    const tick = () => {
      // Nothing to mirror into a tab nobody is looking at, and a Controller
      // should not be polled by every forgotten window.
      if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return
      refreshFleet()
    }
    const timer = setInterval(tick, FLEET_REFRESH_MS)
    return () => clearInterval(timer)
  }, [ctrl.connected])

  const connectController = async (form) => {
    try { const s = await api('controller', { method: 'POST', json: form }); setCtrl(s); setCtrlForm(false); syncController() }
    catch (e) { alert(e.message) }
  }
  // The ⟳ button. Goes through refreshFleet so it cannot race the timer, and
  // adds what only a deliberate press should get: a dialog with the result.
  const syncController = async () => {
    setSyncing(true)
    try {
      const r = await refreshFleet()
      // The timer was already mid-sync. Say so rather than appearing to do
      // nothing -- the note in the sidebar is about to update either way.
      if (r.skipped) { alert('A sync is already running. Its result will appear in a moment.'); return }
      if (r.error) { alert(r.error.message); return }
      const d = r.data || {}
      // A sync that imports nothing used to say so as cheerfully as one that
      // imported everything -- "Synced 0 host(s) (0 agent, 0 SSH)" was the only
      // answer to "connect still isn't showing the hosts". Lead with the count,
      // and carry whatever the backend learned about why.
      const notes = (d.notes || []).join('\n\n')
      alert((d.imported
          ? `Synced ${d.imported} host(s) from the Controller (${d.agents} agent, ${d.ssh_hosts} SSH`
            + (d.offline ? ` · ${d.online} online, ${d.offline} offline).` : ').')
          : 'No hosts were imported from the Controller.')
        + (notes ? `\n\n${notes}` : ''))
    } finally { setSyncing(false) }
  }
  const disconnectController = async () => {
    if (!confirm('Disconnect the Controller? Synced hosts stay in your list but can no longer proxy terminals.')) return
    try { await api('controller', { method: 'DELETE' }); loadCtrl() } catch (e) { alert(e.message) }
  }

  // ---- tree ops on the current workspace ----
  const patch = (fn) => setSpaces((s) => s.map((w, i) => (i === cur ? fn(w) : w)))
  const space = spaces[cur]

  // Open a host. `at` (from a drop on a tile's edge) says WHERE: which pane to split
  // and in which direction. Without it every host landed to the right of the active
  // pane, which meant two different hosts could never be stacked vertically — the
  // layout tree supported 'col' all along, nothing could ask for it.
  const openTerminal = (spec, at = null) => {
    const nl = leaf(spec)
    patch((w) => {
      if (!w.root) return { ...w, root: nl, active: nl.id }
      const target = at?.id || w.active || firstLeafId(w.root)
      return { ...w, root: splitLeaf(w.root, target, at?.dir || 'row', nl, at?.before || false),
               active: nl.id }
    })
  }
  const splitActive = (dir) => {
    if (!space.root) { openTerminal({ kind: 'local', title: 'local' }); return }
    const nl = leaf(specOf(space, space.active) || { kind: 'local', title: 'local' })
    patch((w) => ({ ...w, root: splitLeaf(w.root, w.active, dir, nl), active: nl.id }))
  }

  // ---- drag a host from the sidebar onto the stage to open its terminal ----
  const DND_TYPE = 'application/x-sysible-host'
  // The pane+edge the pointer is over, so the drop is previewed before it happens.
  const [dropAt, setDropAt] = useState(null)
  const [dropAtEmpty, setDropAtEmpty] = useState(false)
  const dragOver = !!dropAt || dropAtEmpty
  const onHostDragStart = (e, spec) => {
    try {
      e.dataTransfer.setData(DND_TYPE, JSON.stringify(spec))
      e.dataTransfer.setData('text/plain', spec.host || spec.title || 'terminal')
      e.dataTransfer.effectAllowed = 'copy'
    } catch { /* dnd unavailable */ }
  }
  // Where in the stage (as a %) the pointer is, so the drop target can be resolved
  // against the same rects the tiles are laid out with.
  const stagePct = (e) => {
    const r = stageRef.current?.getBoundingClientRect()
    if (!r || !r.width || !r.height) return null
    return { x: ((e.clientX - r.left) / r.width) * 100, y: ((e.clientY - r.top) / r.height) * 100 }
  }
  const onStageDragOver = (e) => {
    if (!Array.from(e.dataTransfer.types || []).includes(DND_TYPE)) return
    e.preventDefault(); e.dataTransfer.dropEffect = 'copy'
    const p = stagePct(e)
    const at = p && space.root ? dropTarget(space.root, p.x, p.y) : null
    setDropAtEmpty(!space.root)
    setDropAt(at)
  }
  const onStageDrop = (e) => {
    e.preventDefault()
    const at = dropAt
    setDropAt(null); setDropAtEmpty(false)
    try {
      const spec = JSON.parse(e.dataTransfer.getData(DND_TYPE))
      if (spec && (spec.kind === 'local' || spec.host)) openTerminal(spec, at)
    } catch { /* not a host drag */ }
  }
  const onStageDragLeave = (e) => {
    // Only clear when the pointer really left the stage — dragleave also fires when
    // it crosses between the tiles inside it, and clearing there makes the preview
    // flicker and the drop land nowhere.
    if (e.currentTarget.contains(e.relatedTarget)) return
    setDropAt(null); setDropAtEmpty(false)
  }
  const closeActive = () => space.active && closeTile(space.active)
  // Close a specific pane by id. Closing the last pane leaves the workspace BLANK
  // (drag a host on to open another), rather than respawning a local shell.
  const closeTile = (id) => patch((w) => {
    const root = closeLeaf(w.root, id)
    if (!root) return { ...w, root: null, active: null }
    return { ...w, root, active: (w.active === id ? firstLeafId(root) : w.active) }
  })
  const popOut = () => {
    const sp = specOf(space, space.active)
    if (!sp) return
    const p = new URLSearchParams({ popout: '1', kind: sp.kind, title: sp.title || sp.host || 'local' })
    if (sp.host) p.set('host', sp.host)
    // BASE, not '/'. Behind the SLOP gateway this console is served under /connect/,
    // so a bare '/' is the SLOP PORTAL — popping a terminal out opened the portal's
    // landing page in a little window and threw the session away. Standalone Connect
    // builds with BASE '', where this is unchanged.
    const win = window.open(`${BASE}/?${p.toString()}`,
                            'sysible_term_' + space.active, 'width=900,height=560')
    // Only give up the tile once the window really opened. A blocked popup used to
    // close the pane anyway, so the session was destroyed and nothing replaced it.
    if (!win) {
      alert('Your browser blocked the pop-out window. Allow pop-ups for this site '
            + 'and try again — the terminal has been left where it is.')
      return
    }
    closeActive()   // it now lives in the pop-out window
  }

  // ---- divider drag ----
  const onDragStart = (e, splitId, dir) => {
    e.preventDefault()
    dragRef.current = { splitId, dir }
    const move = (ev) => {
      const d = dragRef.current, box = stageRef.current
      if (!d || !box) return
      const r = box.getBoundingClientRect()
      const ratio = d.dir === 'row' ? (ev.clientX - r.left) / r.width : (ev.clientY - r.top) / r.height
      // Ratio is measured against the whole stage; good enough because a split's rect
      // spans the stage on its cross axis for top-level splits. Nested splits get a
      // proportional feel; clamped in setRatio.
      patch((w) => ({ ...w, root: setRatio(w.root, d.splitId, ratio) }))
    }
    const up = () => { dragRef.current = null; window.removeEventListener('mousemove', move); window.removeEventListener('mouseup', up); document.body.style.cursor = '' }
    document.body.style.cursor = dir === 'row' ? 'col-resize' : 'row-resize'
    window.addEventListener('mousemove', move)
    window.addEventListener('mouseup', up)
  }

  const addHost = async (form) => {
    try { await api('hosts', { method: 'POST', json: form }); setAdding(false); loadHosts() }
    catch (e) { alert(e.message) }
  }
  const delHost = async (name) => {
    if (!confirm(`Remove host “${name}”?`)) return
    try { await api(`hosts/${encodeURIComponent(name)}`, { method: 'DELETE' }); loadHosts() } catch (e) { alert(e.message) }
  }
  const pingAll = async () => {
    setPinging(true)
    try { const d = await api('hosts/ping', { method: 'POST' }); setPing(Object.fromEntries((d.results || []).map((r) => [r.name, r]))) }
    catch (e) { alert(e.message) } finally { setPinging(false) }
  }

  // ---- fleet actions: run one command across every host ----
  const fleetRun = async (command, label) => {
    if (!hosts.length) { alert('No hosts yet.'); return }
    setFleet({ label, loading: true })
    try { const d = await api('fleet/run', { method: 'POST', json: { command } }); setFleet({ label, results: d.results || [] }) }
    catch (e) { setFleet(null); alert(e.message) }
  }
  const runScriptAll = () => { const c = prompt('Command to run on ALL hosts:'); if (c && c.trim()) fleetRun(c, 'Run on all') }
  const restartAgentAll = () => { if (confirm('Restart the Sysible agent on all hosts?')) fleetRun('sudo systemctl restart sysible-agent', 'Restart agent') }
  const dangerAll = (word, cmd, label) => {
    if (prompt(`This will ${label.toUpperCase()} every host. Type ${word} to confirm:`) === word) fleetRun(cmd, label)
  }
  const logout = async () => { try { await api('logout', { method: 'POST' }) } catch { /* */ } onLogout() }

  // Group hosts by environment for the sidebar (Unassigned last), narrowed by
  // the filter box. The environment is the unit an operator thinks in, so the
  // heading is always drawn — a single-environment fleet used to render as a
  // bare list with the environment nowhere on the page.
  const hostQuery = hostFilter.trim().toLowerCase()
  const hostGroups = React.useMemo(() => {
    const m = {}
    const hit = (h) => !hostQuery || [h.name, h.address, h.environment]
      .some((v) => String(v || '').toLowerCase().includes(hostQuery))
    for (const h of hosts) if (hit(h)) (m[h.environment || 'Unassigned'] ||= []).push(h)
    return Object.entries(m).sort((a, b) => (a[0] === 'Unassigned') - (b[0] === 'Unassigned') || a[0].localeCompare(b[0]))
  }, [hosts, hostQuery])
  // Folding is a per-browser view preference, not fleet data, and it has to
  // survive a reload or the drill-down is useless on the fleet it exists for.
  const toggleEnv = (env) => setClosedEnvs((prev) => {
    const next = new Set(prev)
    next.has(env) ? next.delete(env) : next.add(env)
    try { localStorage.setItem(CLOSED_ENVS_KEY, JSON.stringify([...next])) } catch { /* */ }
    return next
  })
  const dotClass = (h) => {
    const p = ping[h.name]
    if (p) { if (p.reachable === true) return ' up'; if (p.reachable === false) return ' down' }
    // Reflect the Controller's own liveness view for agent hosts synced from it.
    if (h.online === true) return ' up'
    if (h.online === false) return ' down'
    return h.source === 'controller' ? ' ctrl' : ''
  }
  const agoText = (sec) => {
    if (!sec) return 'never'
    const d = Math.max(0, Math.floor(Date.now() / 1000 - sec))
    if (d < 60) return d + 's ago'
    if (d < 3600) return Math.floor(d / 60) + 'm ago'
    if (d < 86400) return Math.floor(d / 3600) + 'h ago'
    return Math.floor(d / 86400) + 'd ago'
  }

  return (
    <div className="connect-shell">
      <aside className="side">
        <div className="side-brand"><Logo size={22} /> <span>Sysible <b>Connect</b></span></div>
        <BuildChip build={build} />

        <div className="side-sec">Terminals</div>
        <button className="side-btn" draggable
          onDragStart={(e) => onHostDragStart(e, { kind: 'local', title: 'local' })}
          onClick={() => openTerminal({ kind: 'local', title: 'local' })}>＋ Local shell</button>

        <div className="side-sec">Controller
          {ctrl.connected
            ? <button className="side-add" title="Sync the fleet from the Controller" disabled={syncing} onClick={syncController}>{syncing ? '…' : '⟳'}</button>
            : <button className="side-add" title="Connect a Controller" onClick={() => setCtrlForm(true)}>＋</button>}
        </div>
        {ctrl.connected
          ? <>
              <div className="side-host">
                <span className="side-host-open" title={ctrl.base_url}><span className="dot ok" /> {ctrl.base_url.replace(/^https?:\/\//, '')}</span>
                <button className="side-host-del" title="Disconnect" onClick={disconnectController}>✕</button>
              </div>
              {/* Who terminals & commands run as on each host. Under SSO this is the
                  signed-in SLOP operator, forwarded per request — so the fallback copy
                  must not tell an SSO user to "reconnect with a username & password":
                  there is nothing to reconnect, and SLOP is the only door. */}
              <div className="side-runas" title={ctrl.run_as
                ? `Terminals & commands run as “${ctrl.run_as}” on each host (that account + its sudo), and are attributed to it in the Controller's audit log.`
                : ctrl.sso
                  ? 'Signed in through SLOP, but this account isn’t provisioned on the Controller yet, so terminals run as the Controller’s default account. Add it in SLOP Administration → Accounts.'
                  : 'Connected with an API key only — terminals run as the Controller’s default account. Reconnect with a username & password to run as your own account.'}>
                {ctrl.run_as
                  ? <>runs as <b>{ctrl.run_as}</b></>
                  : (ctrl.sso ? 'no run-as (not provisioned)' : 'API-key connect (no run-as)')}
              </div>
            </>
          : <div className="side-empty">Not connected.</div>}
        {ctrlForm && <ConnectController onCancel={() => setCtrlForm(false)} onSave={connectController} />}

        <div className="side-sec">Hosts
          <span style={{ display: 'flex', gap: 4 }}>
            <button className="side-add" title="Ping all hosts (TCP reach)" disabled={pinging || !hosts.length} onClick={pingAll}>{pinging ? '…' : '◎'}</button>
            <button className="side-add" title="Add host" onClick={() => setAdding(true)}>＋</button>
          </span>
        </div>
        {/* "No hosts yet." on its own was a dead end. The Controller's fleet is
            imported ONCE, when the Controller is connected, and never again -- so
            anyone who enrols hosts after connecting (which is the normal order)
            sits here with a green Controller, five reporting agents on the other
            screen, and nothing. Reported exactly that way. The sync button exists,
            but it is up in the CONTROLLER section under a glyph that reads as
            "refresh the connection", while the two buttons in THIS section ping
            and add. So the empty state now says why it is empty and offers the
            one action that fills it. */}
        {syncNote && <div className="side-empty side-sync-note">{syncNote}</div>}
        {hosts.length === 0 && (ctrl.connected
          ? <div className="side-empty">
              The Controller's hosts are not imported automatically.
              <button className="side-empty-do" disabled={syncing} onClick={syncController}>
                {syncing ? 'Syncing…' : 'Sync hosts from the Controller'}
              </button>
            </div>
          : <div className="side-empty">
              No hosts yet. Connect a Controller above to import its fleet, or add
              one by hand with ＋.
            </div>)}
        {hosts.length > FILTER_HOSTS_FROM && (
          <input className="side-filter" type="search" value={hostFilter}
            placeholder="Filter hosts or environments…"
            onChange={(e) => setHostFilter(e.target.value)} />
        )}
        {hosts.length > 0 && hostGroups.length === 0 && (
          <div className="side-empty">Nothing matches “{hostFilter}”.</div>
        )}
        {hostGroups.map(([env, list]) => {
          // While filtering, groups follow the filter rather than the fold —
          // withholding a match inside a folded environment is the one thing a
          // filter must never do.
          const open = !!hostQuery || !closedEnvs.has(env)
          return (
          <div key={env}>
            <button className={'side-envgroup' + (open ? '' : ' closed')}
              aria-expanded={open} title={(open ? 'Collapse ' : 'Expand ') + env}
              onClick={() => { if (!hostQuery) toggleEnv(env) }}>
              <span className="caret">▸</span>
              <span className="envname">{env}</span>
              <span className="envcount">{list.length}</span>
            </button>
            {open && list.map((h) => {
              const viaCtrl = h.source === 'controller'
              const kind = viaCtrl ? 'controller' : 'ssh'
              const p = ping[h.name]
              const ctrlLive = viaCtrl && h.transport === 'agent' && h.online != null
                ? (h.online ? ` — online (seen ${agoText(h.last_seen)})` : ` — OFFLINE (last seen ${agoText(h.last_seen)})`)
                : ''
              const tip = (viaCtrl
                ? `via Controller (${h.transport || 'agent'}${h.environment ? ' · ' + h.environment : ''})`
                : `SSH ${h.user}@${h.address}:${h.port}`)
                + ctrlLive
                + (p ? ` — ${p.reachable === true ? p.ms + 'ms' : p.reachable === false ? 'unreachable' : p.detail || ''}` : '')
              return (
                <div key={h.name} className="side-host">
                  <button className="side-host-open" title={tip + ' — click to open, or drag onto a pane\'s edge to split (top/bottom stacks, left/right sits alongside)'} draggable
                    onDragStart={(e) => onHostDragStart(e, { kind, host: h.name, title: h.name })}
                    onClick={() => openTerminal({ kind, host: h.name, title: h.name })}>
                    <span className={'dot' + dotClass(h)} /> {h.name}
                    {viaCtrl && <span className="host-badge">{h.transport === 'ssh' ? 'ssh' : 'agent'}</span>}
                  </button>
                  {!viaCtrl && <button className="side-host-del" title="Files (SFTP)" onClick={() => setFilesFor(h.name)}>⌸</button>}
                  <button className="side-host-del" title="Remove" onClick={() => delHost(h.name)}>✕</button>
                </div>
              )
            })}
          </div>
          )
        })}
        {adding && <AddHost onCancel={() => setAdding(false)} onSave={addHost} />}

        {hosts.length > 0 && <>
          <div className="side-sec">Fleet actions <span className="side-sec-count">{hosts.length}</span></div>
          <div className="fleet-group">
            <button className="fleet-btn" onClick={runScriptAll}>Run script on all…</button>
            <button className="fleet-btn" onClick={restartAgentAll}>Restart agent on all</button>
            <div className="fleet-sep">Destructive</div>
            <button className="fleet-btn danger" onClick={() => dangerAll('REBOOT', 'sudo reboot', 'reboot')}>Reboot all</button>
            <button className="fleet-btn danger" onClick={() => dangerAll('POWEROFF', 'sudo poweroff', 'power off')}>Power off all</button>
          </div>
        </>}

        <div className="side-foot">
          <div className="side-foot-who">
            <span className="muted" title={me.user}>{me.user}</span>
            <button className="icon-btn" title={theme === 'light' ? 'Switch to dark theme' : 'Switch to light theme'}
              aria-label="Toggle theme" onClick={() => setTheme(toggleTheme())}>
              {theme === 'light' ? <IconMoon /> : <IconSun />}
            </button>
          </div>
          <div className="side-foot-actions">
            <button className="side-btn ghost" onClick={() => setSudoOpen(true)}
              title="Store the sudo password this account uses on managed hosts">
              {sudoSet ? 'Sudo Password ✓' : 'Sudo Password'}</button>
            <button className="side-btn ghost" onClick={logout}>Sign out</button>
          </div>
        </div>
      </aside>

      <main className="main">
        <div className="tabbar">
          {spaces.map((w, i) => (
            <button key={w.id} className={'tab' + (i === cur ? ' active' : '')}
              onDoubleClick={() => { const n = prompt('Workspace name', w.name); if (n) setSpaces((s) => s.map((x, j) => (j === i ? { ...x, name: n } : x))) }}
              onClick={() => setCur(i)}>{w.name}
              {spaces.length > 1 && <span className="tab-x" onClick={(e) => { e.stopPropagation(); setSpaces((s) => s.filter((_, j) => j !== i)); setCur((c) => Math.max(0, c - (i <= c ? 1 : 0))) }}>✕</span>}
            </button>
          ))}
          {/* Labelled, not a bare ＋: at the far right of a wide tab bar an unlabeled
              glyph reads as decoration, and "there's no real way to add a blank
              workspace" is what that costs. */}
          <button className="tab-add" title="New workspace (blank)"
            onClick={() => { setSpaces((s) => [...s, newWorkspace()]); setCur(spaces.length) }}>＋ Workspace</button>
          <div className="tab-tools">
            <button className="tool" title="Split right — new pane beside this one" aria-label="Split right" onClick={() => splitActive('row')}><IconSplitRight /></button>
            <button className="tool" title="Split down — new pane below this one" aria-label="Split down" onClick={() => splitActive('col')}><IconSplitDown /></button>
            <button className="tool" title="Pop out into its own window" aria-label="Pop out" onClick={popOut}><IconPopout /></button>
          </div>
        </div>

        <div className={'stage' + (dragOver ? ' drag-over' : '')} ref={stageRef}
          onDragOver={onStageDragOver} onDragLeave={onStageDragLeave} onDrop={onStageDrop}>
          {!space.root && (
            <div className="stage-empty">
              <div className="stage-empty-card">
                <div className="stage-empty-title">Empty workspace</div>
                <div className="stage-empty-sub">
                  Drag a host from the sidebar here, or open a shell on this machine.
                </div>
                <button className="stage-empty-btn"
                  onClick={() => openTerminal({ kind: 'local', title: 'local' })}>
                  Open a local shell
                </button>
                <div className="stage-empty-hint">
                  Already have a pane? Drop a host on its <b>top or bottom edge</b> to
                  stack them, or its <b>left or right edge</b> to sit them side by side.
                </div>
              </div>
            </div>
          )}
          {/* Every workspace's terminals stay mounted (inactive ones hidden), so
              switching tabs never drops a session. */}
          {spaces.map((w, i) => {
            const { tiles, dividers } = layout(w.root)
            return (
              <div key={w.id} className="ws-layer" style={{ display: i === cur ? 'block' : 'none' }}>
                {tiles.map((t) => (
                  <div key={t.id} className={'tile' + (t.id === w.active ? ' active' : '')}
                    style={rectStyle(t.rect)} onMouseDown={() => patch((x) => ({ ...x, active: t.id }))}>
                    <div className="tile-h">
                      <span className="tile-title">{t.spec.kind === 'ssh' ? `⚡ ${t.spec.title}` : `▸ ${t.spec.title || 'local'}`}</span>
                      <button className="tile-x" title="Close this terminal" aria-label="Close this terminal"
                        onClick={(e) => { e.stopPropagation(); closeTile(t.id) }}><IconClose /></button>
                    </div>
                    <div className="tile-body"><Terminal spec={t.spec} /></div>
                  </div>
                ))}
                {dividers.map((d) => (
                  <div key={d.id} className={'divider ' + d.dir} style={rectStyle(d.rect)}
                    onMouseDown={(e) => onDragStart(e, d.id, d.dir)} />
                ))}
                {/* Drop preview: the exact half the dragged host will take. Shown
                    only on the workspace being dropped into. */}
                {i === cur && dropAt && (
                  <div className="drop-preview" style={rectStyle(dropAt.rect)}>
                    <span>{dropAt.dir === 'col' ? 'Stack here' : 'Split here'}</span>
                  </div>
                )}
              </div>
            )
          })}
        </div>
      </main>

      {fleet && <FleetResults data={fleet} onClose={() => setFleet(null)} />}
      {filesFor && <FilesModal host={filesFor} onClose={() => setFilesFor(null)} />}
      {sudoOpen && <SudoModal isSet={sudoSet} onSet={setSudoSet} onClose={() => setSudoOpen(false)} />}
    </div>
  )
}

const rectStyle = (r) => ({ left: r.left + '%', top: r.top + '%', width: r.w + '%', height: r.h + '%' })

// The spec of a leaf id in a workspace (walk the tree).
function specOf(space, leafId) {
  const walk = (n) => {
    if (!n) return null
    if (n.t === 'leaf') return n.id === leafId ? n.spec : null
    return walk(n.a) || walk(n.b)
  }
  return walk(space.root)
}

function FilesModal({ host, onClose }) {
  const [data, setData] = useState(null)   // {path, entries}
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)
  const base = `hosts/${encodeURIComponent(host)}/files`
  const load = async (p) => {
    setBusy(true); setErr('')
    try { const d = await api(`${base}/list`, { method: 'POST', json: { path: p } }); setData(d) }
    catch (e) { setErr(e.message) } finally { setBusy(false) }
  }
  useEffect(() => { load('.') }, [])   // eslint-disable-line
  const join = (name) => (data.path.replace(/\/$/, '') + '/' + name)
  const up = () => load(data.path.replace(/\/[^/]+\/?$/, '') || '/')
  const dl = (name) => window.open(apiUrl(`/api/${base}/download?path=${encodeURIComponent(join(name))}`), '_blank')
  const upload = async (fileList) => {
    const f = fileList && fileList[0]; if (!f) return
    setBusy(true); setErr('')
    try {
      const fd = new FormData(); fd.append('file', f); fd.append('path', data.path.replace(/\/$/, '') + '/')
      const res = await fetch(apiUrl(`/api/${base}/upload`), { method: 'POST', body: fd })
      if (!res.ok) throw new Error((await res.json().catch(() => ({}))).detail || res.statusText)
      load(data.path)
    } catch (e) { setErr(e.message) } finally { setBusy(false) }
  }
  return (
    <div className="modal-back" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-h"><b>Files · {host}</b>
          <button className="side-host-del" style={{ marginLeft: 'auto' }} onClick={onClose}>✕</button></div>
        <div className="modal-body">
          <div className="add-host .row" style={{ display: 'flex', gap: 6, alignItems: 'center', marginBottom: 8 }}>
            <button className="side-btn ghost sm" onClick={up} disabled={busy || !data}>↑ Up</button>
            <code className="muted" style={{ flex: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{data?.path || '…'}</code>
            <label className="side-btn sm" style={{ cursor: 'pointer' }}>Upload
              <input type="file" style={{ display: 'none' }} onChange={(e) => upload(e.target.files)} /></label>
          </div>
          {err && <div className="login-err">{err}</div>}
          {busy && <div className="muted">…</div>}
          {data?.entries?.map((e) => (
            <div key={e.name} className="file-row">
              <button className="file-name" onClick={() => e.dir ? load(join(e.name)) : dl(e.name)}>
                {e.dir ? '📁' : '📄'} {e.name}</button>
              {!e.dir && <>
                <span className="muted" style={{ fontSize: 11 }}>{e.size}B</span>
                <button className="side-btn ghost sm" title="Download" aria-label="Download" onClick={() => dl(e.name)}><IconSave /></button>
              </>}
            </div>
          ))}
          {data && !data.entries.length && <div className="muted">(empty)</div>}
        </div>
      </div>
    </div>
  )
}

function FleetResults({ data, onClose }) {
  const ok = (data.results || []).filter((r) => r.ok).length
  return (
    <div className="modal-back" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-h">
          <b>{data.label}</b>
          {data.loading ? <span className="muted"> · running…</span>
            : <span className="muted"> · {ok}/{data.results.length} ok</span>}
          <button className="side-host-del" style={{ marginLeft: 'auto' }} onClick={onClose}>✕</button>
        </div>
        <div className="modal-body">
          {data.loading && <div className="muted">Running across all hosts…</div>}
          {(data.results || []).map((r) => (
            <div key={r.name} className="fleet-row">
              <div className="fleet-name"><span className={'dot' + (r.ok ? ' up' : ' down')} /> {r.name}</div>
              {r.output && <pre className="fleet-out">{r.output}</pre>}
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}

function ConnectController({ onCancel, onSave }) {
  const [f, setF] = useState({ base_url: '', username: '', password: '', totp_code: '', api_key: '' })
  const [useKey, setUseKey] = useState(false)
  const set = (k, v) => setF((s) => ({ ...s, [k]: v }))
  return (
    <div className="add-host">
      <input placeholder="Controller URL (https://host:9000)" value={f.base_url} onChange={(e) => set('base_url', e.target.value)} autoFocus />
      {useKey ? (
        <input placeholder="Backend API key" type="password" value={f.api_key} onChange={(e) => set('api_key', e.target.value)} />
      ) : (
        <>
          <input placeholder="Username" value={f.username} onChange={(e) => set('username', e.target.value)} />
          <input placeholder="Password" type="password" value={f.password} onChange={(e) => set('password', e.target.value)} />
          <input placeholder="MFA code (if enabled)" value={f.totp_code} onChange={(e) => set('totp_code', e.target.value)} />
        </>
      )}
      <button className="link" style={{ background: 'none', border: 0, padding: 0, textAlign: 'left', cursor: 'pointer', fontSize: 12 }}
        onClick={() => setUseKey((v) => !v)}>{useKey ? 'Use username & password instead' : 'Use a backend API key instead'}</button>
      <div className="row" style={{ justifyContent: 'flex-end' }}>
        <button className="side-btn ghost" onClick={onCancel}>Cancel</button>
        <button className="side-btn" onClick={() => onSave(useKey ? { base_url: f.base_url, api_key: f.api_key } : { base_url: f.base_url, username: f.username, password: f.password, totp_code: f.totp_code })}>Connect &amp; sync</button>
      </div>
    </div>
  )
}

function AddHost({ onCancel, onSave }) {
  const [f, setF] = useState({ name: '', address: '', user: 'root', port: 22, password: '', key: '' })
  const set = (k, v) => setF((s) => ({ ...s, [k]: v }))
  return (
    <div className="add-host">
      <input placeholder="Name" value={f.name} onChange={(e) => set('name', e.target.value)} autoFocus />
      <input placeholder="Address (host / IP)" value={f.address} onChange={(e) => set('address', e.target.value)} />
      <div className="row">
        <input placeholder="user" value={f.user} onChange={(e) => set('user', e.target.value)} />
        <input placeholder="port" type="number" value={f.port} onChange={(e) => set('port', Number(e.target.value))} style={{ width: 70 }} />
      </div>
      <input placeholder="Password (optional)" type="password" value={f.password} onChange={(e) => set('password', e.target.value)} />
      <textarea placeholder="Private key (optional, PEM)" rows={2} value={f.key} onChange={(e) => set('key', e.target.value)} />
      <div className="row" style={{ justifyContent: 'flex-end' }}>
        <button className="side-btn ghost" onClick={onCancel}>Cancel</button>
        <button className="side-btn" onClick={() => onSave(f)}>Add host</button>
      </div>
    </div>
  )
}

// Store or clear the sudo password this account uses on managed hosts.
//
// The password is WRITE-ONLY from here: this dialog can set it or clear it, and
// ask whether one is stored, but there is no API that returns it. Sending it into
// a session is a signal over the terminal websocket, and the server writes the
// password into the PTY itself — so it never reaches this page at all.
function SudoModal({ isSet, onSet, onClose }) {
  const [pw, setPw] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const [msg, setMsg] = useState('')
  const [expires, setExpires] = useState(null)

  useEffect(() => {
    api('sudo').then((d) => { onSet(!!d.set); setExpires(d.expires_at || null) }).catch(() => {})
  }, [])   // eslint-disable-line react-hooks/exhaustive-deps

  const save = async () => {
    setErr(''); setMsg(''); setBusy(true)
    try {
      const d = await api('sudo', { method: 'POST', json: { password: pw } })
      onSet(true); setExpires(d.expires_at || null); setPw('')
      setMsg('Saved — encrypted on this server, and never sent back to the browser.')
    } catch (e) { setErr(e.message) } finally { setBusy(false) }
  }
  const clear = async () => {
    setErr(''); setMsg(''); setBusy(true)
    try {
      await api('sudo', { method: 'DELETE' })
      onSet(false); setExpires(null); setMsg('Cleared.')
    } catch (e) { setErr(e.message) } finally { setBusy(false) }
  }

  return (
    <div className="modal-back" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-h"><b>Sudo password</b>
          <button className="side-host-del" style={{ marginLeft: 'auto' }} onClick={onClose}>✕</button></div>
        <div className="modal-body">
          <p className="muted" style={{ marginTop: 0, fontSize: 12.5, lineHeight: 1.5 }}>
            For hosts that don’t allow passwordless sudo. Type it below and press
            <b> Save</b> — that is all this does; nothing runs on any host. It is stored
            encrypted on this server and used only when you press <b>Sudo Password</b>
            in a terminal, which types it into that session at a sudo prompt. It is
            never sent back to this page, and it expires on its own.
          </p>
          {/* THE PASSWORD, NOT THE NAME OF ONE. Reported as "the password is
              calling the secret. It's not working in connect", with three rounds
              of "Sorry, try again" in the terminal. SLEP resolves secrets.NAME
              when it runs a playbook; Connect holds a literal and types it at a
              sudo prompt, so a reference entered here used to be typed verbatim.
              The server refuses it now -- this says so before the typing. */}
          <p className="muted" style={{ marginTop: -4, fontSize: 12.5, lineHeight: 1.5 }}>
            The password itself, not a <code>secrets.NAME</code> reference. That
            spelling works in SLEP playbooks, which read the Secrets store;
            Connect cannot and would type it at the prompt as text.
          </p>
          <div style={{ marginBottom: 8 }}>
            {isSet
              ? <span className="ok-text">✓ A sudo password is stored{expires
                  ? ` until ${new Date(expires * 1000).toLocaleString()}` : ''}.</span>
              : <span className="muted">No sudo password stored.</span>}
          </div>
          <input type="password" autoComplete="new-password" value={pw}
            placeholder={isSet ? 'Enter a new one to replace it' : 'your sudo password'}
            onChange={(e) => setPw(e.target.value)}
            onKeyDown={(e) => { if (e.key === 'Enter' && pw) save() }} />
          {/^(secrets|vault)\./i.test(pw.trim()) && (
            <div className="login-err" style={{ marginTop: 6 }}>
              That is the name of a secret, not a password — Connect cannot look it up.
            </div>
          )}
          {err && <div className="login-err">{err}</div>}
          {msg && <div className="ok-text" style={{ marginTop: 8 }}>{msg}</div>}
          <div style={{ display: 'flex', gap: 6, marginTop: 10 }}>
            <button className="side-btn" disabled={busy || !pw} onClick={save}>Save</button>
            <button className="side-btn ghost" disabled={busy || !isSet} onClick={clear}>Clear</button>
          </div>
        </div>
      </div>
    </div>
  )
}
