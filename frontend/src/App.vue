<script setup lang="ts">
import { onMounted, onBeforeUnmount, ref, computed } from 'vue'
import { EventsOn } from '../wailsjs/runtime/runtime'

type Entry = { id: string; name: string; source: string; type: 'subscription' | 'node' }
type Node = { id: string; tag: string; link: string }
type SpeedResult = { node_id: string; tag: string; ms: number; ok: boolean; error: string }
type NetSpeed = { up_kbs: number; down_kbs: number }
type RuleEntry = {
  id: string
  target: string
  match_type: string
  proxy: boolean
  country_code: string
  country_name: string
  source: string
  remark: string
  created_at: string
  updated_at: string
}
type AppState = {
  entries: Entry[]
  selected_entry_id: string
  selected_node_id: string
  mode: 'rule_v4' | 'global'
  proxy_domains: string
  direct_domains: string
  direct_countries: string
  proxy_all_apps: boolean
  auto_connect_on_start: boolean
  rules: RuleEntry[]
}

type TabKey = 'market' | 'subs'

const state = ref<AppState>({ entries: [], selected_entry_id: '', selected_node_id: '', mode: 'rule_v4', proxy_domains: '', direct_domains: '', direct_countries: 'CN', proxy_all_apps: false, auto_connect_on_start: false, rules: [] })
const sourceInput = ref('')
const selectedNodeId = ref('')
const statusText = ref('未连接')
const logs = ref('')
const loading = ref(false)
const opMessage = ref('')
const parsedByEntry = ref<Record<string, Node[]>>({})
const expanded = ref<Record<string, boolean>>({})
const speedMap = ref<Record<string, string>>({})
const upKbs = ref(0)
const downKbs = ref(0)
const connectedNodeId = ref('')
const entryMenu = ref({ visible: false, x: 0, y: 0, entryId: '', entryType: 'subscription' as Entry['type'] })
const showEntryEditor = ref(false)
const editingEntryId = ref('')
const editingEntrySource = ref('')
const editingEntryTitle = ref('')
const showRulesPanel = ref(false)
const rulesTab = ref<'rules' | 'log'>('rules')
const ruleSearch = ref('')
const rulePage = ref(1)
const rulePageSize = ref(8)
const ruleTargetInput = ref('')
const editingRuleId = ref('')
const editingRuleTarget = ref('')
const ruleLogs = ref('')

const baseEnv = ref<'local'|'prod'>('prod')
const baseUrl = ref('https://funmego.com')
const userName = ref('')
const password = ref('')
const token = ref('')
const userInfo = ref<any>(null)
const webBalanceText = ref('-')
const activeTab = ref<TabKey>('market')
const logExpanded = ref(true)
const subTab = ref<'vpn'|'tg'>('vpn')
const marketTab = ref<'vpn'|'tg'>('vpn')
const webExpanded = ref(false)
const webLoading = ref(false)
const actionBusy = ref('')
const marketServers = ref<any[]>([])
const myVpnLines = ref<any[]>([])
const myMtLines = ref<any[]>([])

const isConnected = computed(() => statusText.value.includes('已连接') || statusText.value.toLowerCase().includes('connected'))
const isLoggedIn = computed(() => !!token.value)
const tgTypeLike = (v: any) => String(v || '').toLowerCase()
const isTelegramService = (server: any) => {
  const t = tgTypeLike(server?.service_type)
  return t.includes('tg') || t.includes('telegram') || t.includes('mtproto')
}
const marketVpnServers = computed(() => marketServers.value.filter((s) => !isTelegramService(s)))
const marketTgServers = computed(() => marketServers.value.filter((s) => isTelegramService(s)))
const pickFirstText = (...values: any[]) => {
  for (const value of values) {
    const text = String(value ?? '').trim()
    if (text && text !== '-') return text
  }
  return '-'
}
const vpnLineIpText = (line: any) => pickFirstText(
  line?.line_ip,
  line?.assigned_ip,
  line?.client_ip,
  line?.public_ip,
  line?.shared_server_ip,
  line?.server_ip,
)

const normalizedRuleText = (value: string) => (value || '').trim().toLowerCase()
const ruleRouteLabel = (rule: RuleEntry) => (rule.proxy ? '走代理' : '直连')
const ruleCountryLabel = (rule: RuleEntry) => pickFirstText(rule.country_code, rule.country_name, '未知')
const ruleVisibleRows = computed(() => {
  const keyword = normalizedRuleText(ruleSearch.value)
  const rows = (state.value.rules || []).filter((rule) => {
    if (!keyword) return true
    return [rule.target, rule.country_code, rule.country_name, rule.source, rule.match_type]
      .some((text) => normalizedRuleText(String(text || '')).includes(keyword))
  })
  return rows
})
const rulePageCount = computed(() => Math.max(1, Math.ceil(ruleVisibleRows.value.length / rulePageSize.value)))
const pagedRules = computed(() => {
  const current = Math.min(Math.max(rulePage.value, 1), rulePageCount.value)
  const start = (current - 1) * rulePageSize.value
  return ruleVisibleRows.value.slice(start, start + rulePageSize.value)
})

const api = (window as any).go?.main?.App

const normalizeBaseUrl = () => {
  baseUrl.value = baseEnv.value === 'local' ? 'http://127.0.0.1:5000' : 'https://funmego.com'
}

const safeBaseUrl = () => {
  let u = (baseUrl.value || '').trim()
  if (!u) return ''
  if (!/^https?:\/\//i.test(u)) u = `http://${u}`
  return u.replace(/\/+$/, '')
}

const parseEntry = async (id: string) => {
  if (!api) return [] as Node[]
  await api.SelectEntry(id)
  const n = (await api.ParseSelectedNodes()) as Node[]
  parsedByEntry.value[id] = n
  const savedNodeId = state.value.selected_entry_id === id ? connectedNodeId.value : ''
  if (savedNodeId && n.some((node) => node.id === savedNodeId)) {
    selectedNodeId.value = savedNodeId
  } else if (n.length) {
    selectedNodeId.value = n[0].id
  }
  return n
}

const closeEntryMenu = () => {
  entryMenu.value.visible = false
}

const openEntryMenu = (event: MouseEvent, entry: Entry) => {
  event.preventDefault()
  event.stopPropagation()
  const menuWidth = 170
  const menuHeight = 92
  const x = Math.min(event.clientX, Math.max(8, window.innerWidth - menuWidth - 8))
  const y = Math.min(event.clientY, Math.max(8, window.innerHeight - menuHeight - 8))
  entryMenu.value = {
    visible: true,
    x,
    y,
    entryId: entry.id,
    entryType: entry.type,
  }
}

const openEntryEditor = () => {
  const entry = state.value.entries.find((item) => item.id === entryMenu.value.entryId)
  if (!entry) return
  editingEntryId.value = entry.id
  editingEntrySource.value = entry.source
  editingEntryTitle.value = entry.type === 'node' ? '编辑节点' : '编辑订阅'
  showEntryEditor.value = true
  closeEntryMenu()
}

const cancelEntryEditor = () => {
  showEntryEditor.value = false
  editingEntryId.value = ''
  editingEntrySource.value = ''
  editingEntryTitle.value = ''
}

const saveEntryEdit = async () => {
  if (!api) return
  const source = editingEntrySource.value.trim()
  if (!source) {
    opMessage.value = '内容不能为空'
    return
  }
  loading.value = true
  try {
    state.value = await api.UpdateEntry(editingEntryId.value, source)
    const selected = state.value.entries.find((e) => e.id === state.value.selected_entry_id)
    sourceInput.value = selected?.source || ''
    selectedNodeId.value = state.value.selected_node_id || ''
    connectedNodeId.value = state.value.selected_node_id || ''
    if (selected?.id) {
      await parseEntry(selected.id).catch(() => [])
      if (selected.type === 'subscription') expanded.value[selected.id] = true
    }
    cancelEntryEditor()
    opMessage.value = '已保存'
  } catch (e: any) {
    opMessage.value = `保存失败：${String(e)}`
  } finally {
    loading.value = false
  }
}

const persistState = async () => {
  if (!api) return
  state.value.selected_node_id = connectedNodeId.value || state.value.selected_node_id || ''
  state.value = await api.SaveState(state.value)
}

const runSpeedTestAll = async () => {
  if (!api || !state.value.entries.length) return
  loading.value = true
  opMessage.value = '全节点测速中...'
  try {
    const m: Record<string, string> = {}
    const prevId = state.value.selected_entry_id
    for (const e of state.value.entries) {
      await api.SelectEntry(e.id)
      const ns = await parseEntry(e.id)
      if (!ns.length) continue
      const rows = (await api.SpeedTestSelected()) as SpeedResult[]
      for (const r of rows) m[r.node_id] = r.ok ? `${r.ms} ms` : '超时'
    }
    if (prevId) await api.SelectEntry(prevId)
    state.value.selected_entry_id = prevId
    speedMap.value = m
    opMessage.value = '全节点测速完成'
  } catch (e: any) {
    opMessage.value = `测速失败：${String(e)}`
  } finally {
    loading.value = false
  }
}

const loadState = async () => {
  if (!api) return
  state.value = await api.LoadState()
  const selected = state.value.entries.find((e) => e.id === state.value.selected_entry_id)
  sourceInput.value = selected?.source || ''
  connectedNodeId.value = state.value.selected_node_id || ''
  selectedNodeId.value = connectedNodeId.value || ''
  if (rulePage.value > rulePageCount.value) rulePage.value = rulePageCount.value
  if (selected?.id) {
    await parseEntry(selected.id)
    if (selected.type === 'subscription') expanded.value[selected.id] = true
  }
}

const loadWebState = () => {
  const t = localStorage.getItem('fm_token')
  const i = localStorage.getItem('fm_user')
  baseEnv.value = 'prod'
  baseUrl.value = 'https://funmego.com'
  if (t) token.value = t
  if (i) userInfo.value = JSON.parse(i)
}

const saveWebState = () => {
  localStorage.setItem('fm_base_url', baseUrl.value)
  if (token.value) localStorage.setItem('fm_token', token.value)
  else localStorage.removeItem('fm_token')
  if (userInfo.value) localStorage.setItem('fm_user', JSON.stringify(userInfo.value))
  else localStorage.removeItem('fm_user')
}

const testApi = async () => {
  if (!api) return
  const msg = await api.WebHealthCheck(safeBaseUrl())
  opMessage.value = msg
}

const loginWeb = async () => {
  if (!api) return
  const data = await api.WebLogin(safeBaseUrl(), userName.value, password.value)
  if (!data?.success) {
    opMessage.value = `登录失败: ${data?.message || '未知错误'}`
    return
  }
  token.value = data.token
  userInfo.value = data.user || { name: userName.value }
  saveWebState()
  opMessage.value = '网站登录成功'
  await loadWebBalance()
  await loadWebPanels()
}

const logoutWeb = () => {
  token.value = ''
  userInfo.value = null
  webBalanceText.value = '-'
  saveWebState()
  opMessage.value = '已退出网站登录'
}

const loadWebBalance = async () => {
  if (!api || !isLoggedIn.value) return
  const d = await api.WebBalance(safeBaseUrl())
  if (!d?.success) {
    webBalanceText.value = '-'
    return
  }
  const b = d.balance || {}
  webBalanceText.value = pickFirstText(b?.amount, b?.balance, b?.available, b?.available_balance, b?.total)
}

const loadWebPanels = async () => {
  if (!api || !isLoggedIn.value) return
  webLoading.value = true
  try {
    const shared = await api.WebSharedOverview(safeBaseUrl())
    if (shared?.success) {
      marketServers.value = shared.servers || []
      myVpnLines.value = shared.my_lines || []
      myMtLines.value = shared.my_mtproto_lines || []
      await loadWebBalance()
      opMessage.value = '已刷新'
    } else {
      opMessage.value = `刷新失败: ${shared?.message || ''}`
    }
  } finally {
    webLoading.value = false
  }
}

const requestServerLine = async (sid: number) => {
  if (!api) return
  actionBusy.value = `req-${sid}`
  try {
    const r = await api.WebRequestLine(safeBaseUrl(), Number(sid || 0))
    opMessage.value = r?.success ? '申请成功' : `申请失败: ${r?.message || ''}`
    await loadWebPanels()
  } finally {
    actionBusy.value = ''
  }
}

const releaseLine = async (lineId: number, mtproto = false) => {
  if (!api) return
  actionBusy.value = `rel-${lineId}`
  try {
    const r = await api.WebReleaseLine(safeBaseUrl(), Number(lineId || 0), !!mtproto)
    opMessage.value = r?.success ? '退订成功' : `退订失败: ${r?.message || ''}`
    await loadWebPanels()
  } finally {
    actionBusy.value = ''
  }
}

const directConnectLine = async (lineId: number) => {
  if (!api) return
  actionBusy.value = `conn-${lineId}`
  try {
    const r = await api.WebLineSubURL(safeBaseUrl(), Number(lineId || 0), 'v2rayn')
    if (!r?.success || !r?.content) {
      opMessage.value = `直连失败: ${r?.message || '未获取到订阅链接'}`
      return
    }
    sourceInput.value = r.content
    await saveCurrent()
    await connect()
  } finally {
    actionBusy.value = ''
  }
}

const copyTelegramLine = async (line: any) => {
  const content = `${line?.server_ip || '-'}:${line?.server_port || '-'}`
  try {
    await navigator.clipboard.writeText(content)
    opMessage.value = `已复制: ${content}`
  } catch (e: any) {
    opMessage.value = `复制失败：${String(e)}`
  }
}

const refreshStatus = async () => {
  if (!api) return
  const s = await api.GetStatus()
  statusText.value = s.message
}

const refreshLogs = async () => {
  if (!api) return
  logs.value = await api.ReadLogs()
}

const refreshRuleLogs = async () => {
  if (!api) return
  ruleLogs.value = await api.ReadRuleLogs()
}

const refreshSpeed = async () => {
  if (!api || !isConnected.value) {
    upKbs.value = 0
    downKbs.value = 0
    return
  }
  const s = (await api.GetRealtimeSpeed()) as NetSpeed
  upKbs.value = Number(s.up_kbs || 0)
  downKbs.value = Number(s.down_kbs || 0)
}

const saveCurrent = async () => {
  if (!api) return
  loading.value = true
  try {
    state.value = await api.SaveEntry(sourceInput.value)
    const id = state.value.selected_entry_id
    if (id) {
      const selected = state.value.entries.find((e) => e.id === id)
      const n = await parseEntry(id)
      if (selected?.type === 'subscription') expanded.value[id] = true
      selectedNodeId.value = n[0]?.id || selectedNodeId.value
    }
    opMessage.value = '已保存并解析'
  } finally {
    loading.value = false
  }
}

const pasteFromClipboard = async () => {
  try {
    const txt = await navigator.clipboard.readText()
    if (txt) sourceInput.value = txt.trim()
  } catch (e: any) {
    opMessage.value = `读取剪贴板失败：${String(e)}`
  }
}

const selectEntry = async (id: string) => {
  if (!api) return
  state.value = await api.SelectEntry(id)
  const selected = state.value.entries.find((e) => e.id === id)
  sourceInput.value = selected?.source || ''
  const n = await parseEntry(id)
  if (selected?.type === 'node') selectedNodeId.value = n[0]?.id || ''
}

const selectNode = async (entryId: string, nodeId: string) => {
  if (!api) return
  await api.SelectEntry(entryId)
  state.value.selected_entry_id = entryId
  selectedNodeId.value = nodeId
}

const connectNode = async (entryId: string, nodeId: string) => {
  if (!nodeId) return
  await selectNode(entryId, nodeId)
  await connect()
}

const toggleExpand = async (entryId: string) => {
  expanded.value[entryId] = !expanded.value[entryId]
  if (expanded.value[entryId] && !parsedByEntry.value[entryId]) await parseEntry(entryId)
}

const deleteEntry = async (id: string) => {
  if (!api) return
  if (!window.confirm('确认删除这个订阅/节点吗？')) return
  loading.value = true
  try {
    state.value = await api.DeleteEntry(id)
    delete parsedByEntry.value[id]
    delete expanded.value[id]
    const selected = state.value.entries.find((e) => e.id === state.value.selected_entry_id)
    sourceInput.value = selected?.source || ''
    selectedNodeId.value = state.value.selected_node_id || ''
    connectedNodeId.value = state.value.selected_node_id || ''
    if (selected?.id) {
      await parseEntry(selected.id).catch(() => [])
      if (selected.type === 'subscription') expanded.value[selected.id] = true
    }
    opMessage.value = '已删除'
  } catch (e: any) {
    opMessage.value = `删除失败：${String(e)}`
  } finally {
    loading.value = false
    closeEntryMenu()
  }
}

const entryLabel = (e: Entry) => {
  const ns = parsedByEntry.value[e.id] || []
  if (e.type === 'node') return ns[0]?.tag || e.name || '单节点'
  return `订阅 (${ns.length || 0})`
}

const singleNodeLatency = (e: Entry) => {
  const ns = parsedByEntry.value[e.id] || []
  return ns[0]?.id ? (speedMap.value[ns[0].id] || '-') : '-'
}

const entrySelectedNodeId = (e: Entry) => {
  const ns = parsedByEntry.value[e.id] || []
  if (e.type === 'node') return ns[0]?.id || ''
  if (state.value.selected_entry_id === e.id) return connectedNodeId.value || ''
  return ''
}

const isEntryConnected = (e: Entry) => {
  const nodeId = entrySelectedNodeId(e)
  return !!nodeId && nodeId === connectedNodeId.value
}

const connect = async () => {
  if (!api) return
  loading.value = true
  opMessage.value = '正在连接...'
  try {
    await persistState()
    await api.ConnectSelected({ node_id: selectedNodeId.value, mode: state.value.mode, proxy: state.value.proxy_domains, direct: state.value.direct_domains, proxy_all_apps: state.value.proxy_all_apps })
    await loadState()
    await refreshStatus()
    if (isConnected.value) window.alert('连接成功')
    opMessage.value = statusText.value || '连接成功'
  } catch (e: any) {
    opMessage.value = `连接失败：${String(e)}`
  } finally {
    loading.value = false
  }
}

const disconnect = async () => {
  if (!api) return
  await api.Disconnect()
  await refreshStatus()
  opMessage.value = '已断开'
}

const restartApp = async () => {
  if (!api) return
  loading.value = true
  try {
    await persistState()
    await api.RestartApp()
    opMessage.value = '正在重启...'
  } catch (e: any) {
    opMessage.value = `重启失败：${String(e)}`
  } finally {
    loading.value = false
  }
}

const openRulesPanel = () => {
  showRulesPanel.value = true
  rulesTab.value = 'rules'
  rulePage.value = 1
}

const closeRulesPanel = () => {
  showRulesPanel.value = false
  editingRuleId.value = ''
  editingRuleTarget.value = ''
}

const addRule = async () => {
  if (!api) return
  const target = ruleTargetInput.value.trim()
  if (!target) {
    opMessage.value = '请输入域名或IP'
    return
  }
  loading.value = true
  try {
    await api.AddRule(target, '')
    await loadState()
    ruleTargetInput.value = ''
    opMessage.value = '规则已加入并自动识别'
  } catch (e: any) {
    opMessage.value = `添加规则失败：${String(e)}`
  } finally {
    loading.value = false
  }
}

const startEditRule = (rule: RuleEntry) => {
  editingRuleId.value = rule.id
  editingRuleTarget.value = rule.target
}

const cancelEditRule = () => {
  editingRuleId.value = ''
  editingRuleTarget.value = ''
}

const saveRuleEdit = async (rule: RuleEntry) => {
  const target = editingRuleTarget.value.trim()
  if (!target) {
    opMessage.value = '规则目标不能为空'
    return
  }
  if (!api) return
  try {
    loading.value = true
    await api.UpdateRule(rule.id, target, '')
    await loadState()
    cancelEditRule()
    opMessage.value = '规则已保存'
  } catch (e: any) {
    opMessage.value = `保存规则失败：${String(e)}`
  } finally {
    loading.value = false
  }
}

const toggleRuleProxy = async (rule: RuleEntry) => {
  const index = state.value.rules.findIndex((item) => item.id === rule.id)
  if (index < 0) return
  state.value.rules[index].updated_at = new Date().toISOString()
  await persistState()
}

const deleteRule = async (ruleId: string) => {
  state.value.rules = state.value.rules.filter((rule) => rule.id !== ruleId)
  if (editingRuleId.value === ruleId) cancelEditRule()
  await persistState()
  opMessage.value = '规则已删除'
}

onMounted(async () => {
  EventsOn('tray-status', async (message: string) => {
    opMessage.value = message
    await loadState()
    await refreshStatus()
    await refreshSpeed()
  })
  EventsOn('rules-updated', async () => {
    await loadState()
  })
  loadWebState()
  if (token.value) {
    await loadWebBalance()
    await loadWebPanels()
  }
  await loadState()
  await refreshStatus()
  await refreshLogs()
  await refreshRuleLogs()
  await refreshSpeed()
  window.addEventListener('click', closeEntryMenu)
  window.addEventListener('contextmenu', closeEntryMenu)
  window.addEventListener('scroll', closeEntryMenu, true)
  setInterval(refreshStatus, 2000)
  setInterval(refreshLogs, 1500)
  setInterval(refreshRuleLogs, 1500)
  setInterval(refreshSpeed, 1000)
})

onBeforeUnmount(() => {
  window.removeEventListener('click', closeEntryMenu)
  window.removeEventListener('contextmenu', closeEntryMenu)
  window.removeEventListener('scroll', closeEntryMenu, true)
})
</script>

<template>
  <div class="page">
    <div class="toolbar">
      <div class="title">funmego.com</div>
      <div class="status">状态: {{ statusText }} | ↓ {{ downKbs.toFixed(1) }} KB/s ↑ {{ upKbs.toFixed(1) }} KB/s</div>
    </div>
    <div class="top-msg">{{ opMessage }}</div>

    <div class="content">
      <div class="left">
        <div class="panel-title row-head"><span>已保存节点</span><button class="mini" :disabled="loading" @click="runSpeedTestAll">测速</button></div>
        <div class="list">
          <div v-for="e in state.entries" :key="e.id" class="entry-wrap">
            <div class="item" :class="{ active: e.id === state.selected_entry_id, connected: isEntryConnected(e) }" @click="selectEntry(e.id)" @dblclick="e.type==='node' ? connectNode(e.id, (parsedByEntry[e.id]||[])[0]?.id || '') : null" @contextmenu.prevent="openEntryMenu($event, e)">
              <button v-if="e.type === 'subscription'" class="exp" @click.stop="toggleExpand(e.id)">{{ expanded[e.id] ? '▾' : '▸' }}</button>
              <span v-else class="exp">•</span>
              <span class="txt">{{ entryLabel(e) }}</span>
              <span class="latency">{{ e.type==='node' ? singleNodeLatency(e) : '' }}</span>
              <button class="del" title="删除" @click.stop="deleteEntry(e.id)">🗑</button>
            </div>
            <div v-if="e.type === 'subscription' && expanded[e.id]" class="sub-list">
              <div v-for="n in (parsedByEntry[e.id] || [])" :key="n.id" class="sub-item" :class="{ selected: selectedNodeId === n.id, connected: selectedNodeId === n.id }" @click="selectNode(e.id, n.id)" @dblclick="connectNode(e.id, n.id)">
                <span>{{ n.tag }}</span><span class="latency">{{ speedMap[n.id] || '-' }}</span>
              </div>
            </div>
          </div>
        </div>
      </div>

      <div class="right">
        <div class="webbox section-a">
          <div class="section-title">快速操作区</div>
          <div class="row">
            <input v-model="sourceInput" class="input" placeholder="粘贴订阅链接或vless://..." />
            <button :disabled="loading" @click="pasteFromClipboard">粘贴</button>
            <button :disabled="loading" @click="saveCurrent">保存</button>
          </div>

          <div class="row">
            <select v-model="state.mode" class="input mode">
              <option value="rule_v4">V4绕过大陆（规则模式）</option>
              <option value="global">全局代理</option>
            </select>
            <label class="toggle"><input type="checkbox" v-model="state.proxy_all_apps" /> 代理所有应用</label>
            <button :disabled="loading || !selectedNodeId || isConnected" :class="{ off: isConnected }" @click="connect">连接</button>
            <button :disabled="loading" @click="disconnect">断开</button>
            <button :disabled="loading" @click="restartApp">重启软件</button>
          </div>

          <div class="row">
            <input v-model="state.direct_countries" class="input country-input" placeholder="直连国家代码，例如 CN,HK,MO,SG" @change="persistState" />
            <span class="muted">默认 CN 直连，其他国家走代理</span>
          </div>

          <div class="row">
            <button @click="openRulesPanel">规则集（{{ state.rules.length }}）</button>
            <span class="muted">自动识别 + V4 兜底</span>
          </div>

        </div>

        <div class="section-b web-login-bar" :class="{open:webExpanded}">
          <div class="logs-head">
            <span>网站登录区</span>
            <button class="mini" @click="webExpanded=!webExpanded">{{ webExpanded ? '收起' : '展开' }}</button>
          </div>
          <div class="web-login-content">
          <div class="webrow">
            <select v-model="baseEnv" class="mini-input" @change="normalizeBaseUrl()">
              <option value="local">本地调试</option>
              <option value="prod">funmego.com</option>
            </select>
            <button @click="testApi">测试连通</button>
          </div>
          <div class="webrow" v-if="!isLoggedIn">
            <input v-model="userName" class="mini-input" placeholder="账号" />
            <input v-model="password" class="mini-input" type="password" placeholder="密码" />
            <button @click="loginWeb">登录网站</button>
          </div>
          <div class="webrow" v-else>
            <span>已登录：{{ userInfo?.name || userInfo?.email || '用户' }}</span>
            <span>余额：{{ webBalanceText }}</span>
            <button @click="logoutWeb">退出</button>
          </div>
          <div class="tabs">
            <button :class="{tabon:activeTab==='market'}" @click="activeTab='market'">线路市场</button>
            <button :class="{tabon:activeTab==='subs'}" @click="activeTab='subs'">我的订阅</button>
            <button :disabled="webLoading" @click="loadWebPanels">{{ webLoading ? '刷新中...' : '刷新' }}</button>
          </div>
          <div class="tabpanel">
            <div v-if="activeTab==='market'">
              <div class="tabs subtabs">
                <button :class="{tabon:marketTab==='vpn'}" @click="marketTab='vpn'">VPN</button>
                <button :class="{tabon:marketTab==='tg'}" @click="marketTab='tg'">telegram专用</button>
              </div>
              <div class="muted" v-if="marketTab==='vpn'">VPN服务器数: {{ marketVpnServers.length }}</div>
              <div class="muted" v-else>TG服务器数: {{ marketTgServers.length }}</div>
              <div v-if="marketTab==='vpn' && !marketVpnServers.length" class="muted">暂无可申请VPN服务器</div>
              <div v-if="marketTab==='tg' && !marketTgServers.length" class="muted">暂无可申请Telegram专用服务器</div>
              <div v-for="s in (marketTab==='vpn' ? marketVpnServers : marketTgServers)" :key="`s-${s.id}`" class="web-item">
                <div class="web-main">#{{ s.id }} · {{ s.name }} · {{ s.region || '-' }} · {{ s.service_type || 'vpn' }}</div>
                <button :disabled="actionBusy===`req-${s.id}`" @click="requestServerLine(Number(s.id||0))">{{ actionBusy===`req-${s.id}` ? '申请中...' : '申请' }}</button>
              </div>
            </div>
            <div v-else>
              <div class="tabs subtabs">
                <button :class="{tabon:subTab==='vpn'}" @click="subTab='vpn'">VPN</button>
                <button :class="{tabon:subTab==='tg'}" @click="subTab='tg'">telegram专用</button>
              </div>
              <div class="muted">VPN线路数: {{ myVpnLines.length }} · TG线路数: {{ myMtLines.length }}</div>
              <div v-if="subTab==='vpn'">
                <div v-for="l in myVpnLines" :key="`v-${l.id}`" class="web-item">
                  <div class="web-main">#{{ l.id }} · 线路IP {{ vpnLineIpText(l) }} · 服务器IP {{ pickFirstText(l.shared_server_ip, l.server_ip) }} · 状态 {{ l.status || '-' }} · 地域 {{ l.shared_server_region || '-' }} · 服务器 {{ l.shared_server_name || '-' }}</div>
                  <div class="btns">
                    <button :disabled="actionBusy===`conn-${l.id}`" @click="directConnectLine(Number(l.id||0))">{{ actionBusy===`conn-${l.id}` ? '连接中...' : '直接连接' }}</button>
                    <button :disabled="actionBusy===`rel-${l.id}`" @click="releaseLine(Number(l.id||0), false)">{{ actionBusy===`rel-${l.id}` ? '退订中...' : '退订' }}</button>
                  </div>
                </div>
              </div>
              <div v-else>
                <div v-for="l in myMtLines" :key="`m-${l.id}`" class="web-item">
                  <div class="web-main">#{{ l.id }} · 服务器IP {{ l.server_ip || '-' }} · 端口 {{ l.server_port || '-' }} · 状态 {{ l.status || '-' }} · 带宽 {{ l.bandwidth_mbps || '-' }}Mbps</div>
                  <div class="btns">
                    <button @click="copyTelegramLine(l)">复制</button>
                    <button :disabled="actionBusy===`rel-${l.id}`" @click="releaseLine(Number(l.id||0), true)">{{ actionBusy===`rel-${l.id}` ? '退订中...' : '退订' }}</button>
                  </div>
                </div>
              </div>
            </div>
          </div>
          </div>
        </div>

        <div class="logs-bar" :class="{open:logExpanded}">
          <div class="logs-head"><span>运行日志</span><button class="mini" @click="logExpanded=!logExpanded">{{ logExpanded ? '收起' : '展开' }}</button></div>
          <textarea class="logs" :value="logs" readonly />
        </div>
      </div>
    </div>

    <div v-if="entryMenu.visible" class="entry-menu" :style="{ left: `${entryMenu.x}px`, top: `${entryMenu.y}px` }" @click.stop>
      <button @click="openEntryEditor">编辑{{ entryMenu.entryType === 'node' ? '节点' : '订阅' }}</button>
      <button class="danger" @click="deleteEntry(entryMenu.entryId)">删除</button>
    </div>

    <div v-if="showEntryEditor" class="rules-mask" @click.self="cancelEntryEditor">
      <div class="rules-panel entry-editor">
        <div class="rules-head">
          <div>
            <div class="rules-title">{{ editingEntryTitle }}</div>
            <div class="muted">支持直接修改订阅链接或节点链接，保存后立即生效。</div>
          </div>
          <div class="rules-head-actions">
            <button class="mini" @click="cancelEntryEditor">关闭</button>
          </div>
        </div>
        <div class="entry-editor-body">
          <textarea v-model="editingEntrySource" class="entry-editor-text" placeholder="粘贴新的订阅链接或节点链接"></textarea>
        </div>
        <div class="rules-foot">
          <button @click="saveEntryEdit">保存</button>
          <button @click="cancelEntryEditor">取消</button>
        </div>
      </div>
    </div>

    <div v-if="showRulesPanel" class="rules-mask">
      <div class="rules-panel">
        <div class="rules-head">
          <div>
            <div class="rules-title">规则集</div>
            <div class="muted">新增后自动识别国家，已存在的记录不会重复查询。</div>
          </div>
          <div class="rules-head-actions">
            <button class="mini" :class="{ tabon: rulesTab === 'rules' }" @click="rulesTab = 'rules'">规则集</button>
            <button class="mini" :class="{ tabon: rulesTab === 'log' }" @click="rulesTab = 'log'">识别日志</button>
            <button class="mini" @click="closeRulesPanel">关闭</button>
          </div>
        </div>

        <template v-if="rulesTab === 'rules'">
          <div class="rules-tools">
            <input v-model="ruleSearch" class="input" placeholder="搜索域名、IP、国家..." />
            <input v-model="ruleTargetInput" class="input" placeholder="新增域名或IP" />
            <button :disabled="loading" @click="addRule">{{ loading ? '处理中...' : '添加并识别' }}</button>
          </div>

          <div class="rules-body">
            <div v-for="rule in pagedRules" :key="rule.id" class="rule-row" :class="{ editing: editingRuleId === rule.id }">
              <label class="rule-check">
                <input v-model="rule.proxy" type="checkbox" @change="toggleRuleProxy(rule)" />
                <span>{{ ruleRouteLabel(rule) }}</span>
              </label>

              <template v-if="editingRuleId === rule.id">
                <input v-model="editingRuleTarget" class="input rule-edit-input" placeholder="域名或IP" />
                <div class="rule-meta">{{ ruleCountryLabel(rule) }} · {{ rule.match_type || '-' }} · {{ rule.source || '-' }}</div>
                <div class="rule-actions">
                  <button @click="saveRuleEdit(rule)">保存</button>
                  <button @click="cancelEditRule">取消</button>
                </div>
              </template>
              <template v-else>
                <div class="rule-main">
                  <div class="rule-target">目标：{{ rule.target || '（未识别目标）' }}</div>
                  <div class="rule-sub">
                    国家：{{ ruleCountryLabel(rule) }} · 类型：{{ rule.match_type || '-' }} · 来源：{{ rule.source || '-' }}
                  </div>
                </div>
                <div class="rule-actions">
                  <button @click="startEditRule(rule)">编辑</button>
                  <button @click="deleteRule(rule.id)">删除</button>
                </div>
              </template>
            </div>
            <div v-if="!pagedRules.length" class="muted rule-empty">暂无规则，先添加一个域名或IP试试。</div>
          </div>

          <div class="rules-foot">
            <button :disabled="rulePage <= 1" @click="rulePage--">上一页</button>
            <span>第 {{ rulePage }} / {{ rulePageCount }} 页 · 共 {{ ruleVisibleRows.length }} 条</span>
            <button :disabled="rulePage >= rulePageCount" @click="rulePage++">下一页</button>
          </div>
        </template>

        <template v-else>
          <div class="rules-log-note">这里显示规则识别过程：接口请求、命中缓存、识别成功/失败、写入规则集。</div>
          <textarea class="rules-log" :value="ruleLogs" readonly />
          <div class="rules-foot">
            <button @click="refreshRuleLogs">刷新日志</button>
            <span>识别日志会实时追加到本地文件</span>
          </div>
        </template>
      </div>
    </div>
  </div>
</template>

<style scoped>
.page { padding: 14px; color: #222; font-family: "Microsoft YaHei UI", sans-serif; }
.toolbar { display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; }
.title { font-size: 18px; font-weight: 700; }
.status { font-size: 13px; color: #0f766e; }
.content { display: flex; gap: 12px; min-height: 620px; }
.left { width: 360px; min-width: 360px; max-width: 360px; border: 1px solid #d8dee9; border-radius: 10px; overflow: hidden; }
.right { flex: 1; min-width: 0; border: 1px solid #d8dee9; border-radius: 10px; padding: 10px; display:flex; flex-direction:column; }
.webbox { border:1px solid #dbe3ef; border-radius:8px; background:#f8fbff; padding:8px; margin-bottom:8px; }
.section-a { background:#f5f9ff; }
.section-b { border:1px solid #dbe3ef; border-radius:8px; background:#f9fbf7; padding:8px; margin-bottom:8px; }
.web-login-bar { padding:0; overflow:hidden; height:40px; transition:height .2s ease; display:flex; flex-direction:column; }
.web-login-bar.open { height:420px; }
.web-login-content { padding:8px; border-top:1px solid #e2e8f0; overflow:auto; flex:1; min-height:0; }
.section-title { font-size:12px; font-weight:700; color:#334155; margin:0 0 8px 0; }
.webrow { display:flex; gap:8px; align-items:center; margin-bottom:6px; }
.tabs { display:flex; gap:6px; margin-top:6px; }
.tabs button { padding:6px 10px; font-size:12px; }
.tabon { background:#dbeafe; color:#1d4ed8; border-color:#93c5fd; }
.tabpanel { border:1px dashed #cbd5e1; border-radius:6px; padding:8px; font-size:12px; color:#334155; min-height:120px; max-height:260px; overflow:auto; margin-top:6px; background:#ffffff; }
.web-item { display:flex; align-items:center; justify-content:space-between; gap:8px; border:1px solid #e2e8f0; border-radius:6px; padding:6px; margin-top:6px; background:#fff; }
.web-item.no-btn { justify-content:flex-start; }
.web-main { font-size:12px; color:#334155; word-break:break-all; }
.muted { font-size:12px; color:#64748b; }
.btns { display:flex; gap:6px; }
.subtabs { margin-top:4px; margin-bottom:6px; }
.panel-title { font-weight: 700; font-size: 14px; padding: 10px; }
.row-head { display:flex; align-items:center; justify-content:space-between; gap:8px; }
.mini { padding: 4px 10px; font-size: 12px; border-radius: 6px; }
.list { max-height: 560px; overflow: auto; padding: 0 8px 8px; }
.entry-wrap { margin-top: 6px; }
.item { display: flex; align-items: center; gap: 8px; border: 1px solid #e5e7eb; border-radius: 8px; padding: 6px; cursor: pointer; }
.item.active { background: #eff6ff; border-color: #93c5fd; }
.item.connected { background: #ecfdf5; border-color: #34d399; }
.item.active.connected { background: #d1fae5; border-color: #10b981; }
.txt { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 12px; }
.del { width: 28px; height: 24px; border: 1px solid #ef4444; color: #ef4444; background: #fff; border-radius: 4px; padding: 0; }
.exp { width: 20px; height: 20px; border: 0; background: transparent; color: #475569; padding: 0; text-align:center; }
.sub-list { margin: 4px 0 0 24px; border-left: 2px solid #e2e8f0; padding-left: 8px; }
.sub-item { display:flex; justify-content:space-between; padding: 4px 6px; margin: 2px 0; border-radius: 6px; font-size: 12px; cursor: pointer; color: #334155; }
.sub-item.selected { background: #dbeafe; color: #1d4ed8; font-weight: 700; }
.sub-item.connected { background: #dcfce7; color: #166534; font-weight: 700; }
.latency { min-width: 56px; text-align:right; color:#0f766e; margin-left:10px; font-size:12px; }
.row { display: flex; gap: 8px; margin-bottom: 8px; align-items:center; }
.input { flex: 1; min-width: 0; border: 1px solid #cbd5e1; border-radius: 8px; padding: 8px; }
.country-input { flex: 0 0 240px; max-width: 240px; }
.mini-input { border: 1px solid #cbd5e1; border-radius: 8px; padding: 8px; min-width:130px; }
.mode { max-width: 260px; }
.toggle { border:1px solid #cbd5e1; border-radius:8px; padding:6px 10px; font-size:12px; color:#334155; }
button { border: 1px solid #2563eb; color: #2563eb; background: #fff; border-radius: 8px; padding: 8px 12px; }
button.off { background:#e5e7eb; color:#6b7280; border-color:#cbd5e1; }
.editor { border:1px solid #dbe3ef; border-radius:8px; padding:8px; margin-bottom:8px; background:#f8fbff; }
.editor-title { font-size:12px; color:#334155; margin-bottom:6px; }
.editor-box { width:100%; height:100px; border:1px solid #cbd5e1; border-radius:6px; padding:6px; font-family:Consolas, monospace; }
.editor-actions { display:flex; gap:8px; margin-top:6px; }
.top-msg { min-height: 20px; color: #0f766e; font-size: 13px; margin: 0 0 10px; }
.msg { min-height: 20px; color: #0f766e; font-size: 13px; margin: 2px 0 6px; }
.logs-bar { margin-top:auto; border:1px solid #dbe3ef; border-radius:8px; overflow:hidden; height:50px; transition:height .2s ease; }
.logs-bar.open { height:190px; }
.logs-head { display:flex; justify-content:space-between; align-items:center; padding:6px 8px; background:#f8fbff; font-size:12px; }
.logs { width: 100%; height: calc(100% - 32px); border: 0; border-top: 1px solid #e2e8f0; padding: 6px; font-family: Consolas, monospace; font-size: 11px; resize:none; }
.entry-menu { position: fixed; z-index: 60; min-width: 160px; background: #fff; border: 1px solid #cbd5e1; border-radius: 10px; box-shadow: 0 14px 30px rgba(15, 23, 42, 0.22); padding: 6px; display:flex; flex-direction:column; gap: 4px; }
.entry-menu button { width: 100%; text-align: left; padding: 7px 10px; border-radius: 8px; border-color: #e2e8f0; color: #0f172a; background: #fff; }
.entry-menu button:hover { background: #eff6ff; border-color: #93c5fd; }
.entry-menu button.danger { color: #dc2626; }
.entry-menu button.danger:hover { background: #fef2f2; border-color: #fca5a5; }
.entry-editor { width: min(900px, 100%); }
.entry-editor-body { display:flex; flex-direction:column; gap:8px; }
.entry-editor-text { width: 100%; min-height: 280px; border: 1px solid #cbd5e1; border-radius: 10px; padding: 10px; font-family: Consolas, monospace; font-size: 12px; line-height: 1.5; resize: vertical; }
.rules-mask { position: fixed; inset: 0; background: rgba(15, 23, 42, 0.45); display:flex; align-items:center; justify-content:center; z-index: 50; padding: 16px; }
.rules-panel { width: min(1100px, 100%); max-height: 90vh; background: #fff; border-radius: 14px; padding: 14px; display:flex; flex-direction:column; gap: 10px; box-shadow: 0 20px 50px rgba(15, 23, 42, 0.25); }
.rules-head { display:flex; align-items:flex-start; justify-content:space-between; gap: 8px; }
.rules-head-actions { display:flex; gap: 6px; align-items:center; flex-wrap:wrap; }
.rules-title { font-size: 16px; font-weight: 700; margin-bottom: 4px; }
.rules-tools { display:grid; grid-template-columns: 1.4fr 1fr 1fr auto; gap: 8px; align-items:center; }
.rules-body { border:1px solid #e2e8f0; border-radius: 10px; overflow:auto; max-height: 62vh; padding: 8px; display:flex; flex-direction:column; gap:8px; background:#f8fafc; }
.rules-log-note { font-size: 12px; color:#64748b; padding: 2px 2px 0; }
.rules-log { width:100%; min-height: 56vh; border:1px solid #e2e8f0; border-radius:10px; padding:10px; font-family: Consolas, monospace; font-size:12px; line-height:1.5; resize:none; background:#f8fafc; color:#0f172a; }
.rule-row { display:flex; align-items:center; gap: 10px; border:1px solid #e2e8f0; border-radius: 10px; padding: 10px; background:#fff; }
.rule-row.editing { border-color:#93c5fd; background:#eff6ff; }
.rule-check { min-width: 92px; display:flex; align-items:center; gap:6px; font-size:12px; color:#334155; }
.rule-main { flex:1; min-width:0; display:flex; flex-direction:column; gap:4px; }
.rule-target { font-weight:700; color:#0f172a; word-break:break-all; }
.rule-sub { font-size:12px; color:#64748b; word-break:break-all; }
.rule-meta { font-size:12px; color:#475569; min-width: 220px; }
.rule-edit-input { min-width: 220px; flex: 1; }
.rule-actions { display:flex; gap:6px; flex-wrap:wrap; justify-content:flex-end; min-width: 140px; }
.rules-foot { display:flex; align-items:center; justify-content:space-between; gap: 8px; font-size:12px; color:#475569; }
.rule-empty { text-align:center; padding: 18px 8px; }
</style>
