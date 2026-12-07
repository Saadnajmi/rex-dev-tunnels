-- Rex over Microsoft Dev Tunnels: share this Rex server with your own Entra ID
-- account, and connect to other Rex servers shared the same way.
--
-- Load it from init.lua with:  require("devtunnel")
--
-- State lives in ~/.config/rex/devtunnel (mode 0700).
-- Tunnels are ALWAYS created owner-only (never --allow-anonymous, never org-wide).
-- On the host, a loopback-only TCP->Unix bridge (127.0.0.1:<port> -> rex.sock)
-- lets Rex authenticate via the forwarder's local UID without --allow-anonymous.

local M = {}

local HOME = os.getenv("HOME") or ""
local CONFIG = os.getenv("XDG_CONFIG_HOME") or (HOME .. "/.config")
local DIR = CONFIG .. "/rex/devtunnel"
local TUNNEL_FILE = DIR .. "/tunnel"
local HOSTS_FILE = DIR .. "/hosts.json"
local SERVE_SH = DIR .. "/serve.sh"
local DEFAULT_PORT = 17397
local DEFAULT_EXPIRATION = "30d"
local SHARE_LABEL = "Dev Tunnel Share"

local function trim(s)
  return (s:gsub("^%s+", ""):gsub("%s+$", ""))
end

local function exists(path)
  local f = io.open(path, "r")
  if f then f:close() return true end
  return false
end

local function read_file(path)
  local f = io.open(path, "r")
  if not f then return nil end
  local s = f:read("*a")
  f:close()
  return s
end

local function run(argv, opts)
  opts = opts or {}
  opts.timeout = opts.timeout or 30
  local r, err = rex.exec(argv, opts)
  if r == nil then error(err, 0) end
  if not r.ok then
    error(argv[1] .. " failed: " .. trim(r.stderr ~= "" and r.stderr or r.stdout), 0)
  end
  return r
end

local function write_private(path, data)
  local f = assert(io.open(path, "w"))
  f:write(data)
  f:close()
  run{ "chmod", "600", path }
end

local function ensure_dir()
  run{ "mkdir", "-p", DIR }
  run{ "chmod", "700", DIR }
end

local function devtunnel_bin()
  local candidates = {
    "/opt/homebrew/bin/devtunnel",
    "/usr/local/bin/devtunnel",
    "/usr/bin/devtunnel",
    HOME .. "/bin/devtunnel",
  }
  for _, p in ipairs(candidates) do
    if exists(p) then return p end
  end
  return "devtunnel"
end

local function copy_to_clipboard(text)
  if exists("/usr/bin/pbcopy") then
    rex.exec({ "/usr/bin/pbcopy" }, { stdin = text, timeout = 5 })
    return true
  end
  return false
end

-- Auth & Tunnel -----------------------------------------------------------

local function current_user()
  local r, err = rex.exec({ devtunnel_bin(), "user", "show" }, { timeout = 15 })
  if r == nil then error(err, 0) end
  local out = trim((r.stdout or "") .. "\n" .. (r.stderr or ""))
  local user = out:match("Logged in as ([^%s]+) using ([^%.]+)")
  if not r.ok or not user then
    error("not signed in to devtunnel: run `devtunnel user login -e` first", 0)
  end
  return user
end

local function tunnel_exists(tunnel_id)
  if not tunnel_id or tunnel_id == "" then return false end
  local r = rex.exec({ devtunnel_bin(), "show", tunnel_id, "-j" }, { timeout = 15 })
  return r ~= nil and r.ok
end

local function ensure_tunnel(port, expiration)
  ensure_dir()
  local saved = trim(read_file(TUNNEL_FILE) or "")
  if saved ~= "" and tunnel_exists(saved) then
    -- Ensure the requested port exists on the tunnel (ignore if already present).
    rex.exec({
      devtunnel_bin(), "port", "create", saved,
      "-p", tostring(port), "--protocol", "auto",
    }, { timeout = 15 })
    return saved
  end

  local r = run({
    devtunnel_bin(), "create",
    "-e", expiration or DEFAULT_EXPIRATION,
    "-d", "rex-server",
    "-j",
  }, { timeout = 30 })
  local data = rex.json.decode(r.stdout)
  local tid = data and data.tunnel and data.tunnel.tunnelId
  if not tid or tid == "" then
    error("could not parse tunnelId from `devtunnel create`", 0)
  end
  run({
    devtunnel_bin(), "port", "create", tid,
    "-p", tostring(port), "--protocol", "auto",
  }, { timeout = 20 })
  write_private(TUNNEL_FILE, tid .. "\n")
  return tid
end

-- Windows & Rex Server ----------------------------------------------------

local function close_windows_labelled(label)
  local view = rex.session.view{}
  for _, w in ipairs((view and view.windows) or {}) do
    if w.label == label then
      rex.session.close_window{ window_id = w.window_id }
    end
  end
end

local function open_tab(label, command)
  close_windows_labelled(label)
  local w, err = rex.session.new_window{
    window_label = label,
    focus = false,
    layout = rex.layout.block{
      flavor = "com.superlogical.terminal.shell",
      options = { command = command, exit = { on_completion = false } },
    },
  }
  if err ~= nil then error(err, 0) end
  return w
end

local function server_socket()
  local status, err = rex.call("server.status")
  if status == nil then error(err, 0) end
  local fallback
  for _, l in ipairs(status.listeners or {}) do
    if l.transport == "unix" and l.addresses and l.addresses[1] then
      if l.primary then return l.addresses[1] end
      fallback = fallback or l.addresses[1]
    end
  end
  if fallback then return fallback end
  error("this server has no Unix socket to share", 0)
end

-- Saved Remote Hosts ------------------------------------------------------

local function read_hosts()
  local s = read_file(HOSTS_FILE)
  if not s or s == "" then return {} end
  return rex.json.decode(s) or {}
end

local function write_hosts(hosts)
  ensure_dir()
  write_private(HOSTS_FILE, rex.json.encode(hosts, { indent = true }))
end

local function put_rex_host(label, endpoint)
  local list = rex.call("hosts.list") or {}
  local host = { label = label, endpoints = { endpoint }, icon = "link" }
  for _, h in ipairs(list.hosts or {}) do
    if h.label:lower() == label:lower() then host.id = h.id end
  end
  local _, err = rex.call("hosts.put", { host = host })
  if err ~= nil then error(err, 0) end
end

local function connect(label, entry)
  local port = entry.port or DEFAULT_PORT
  local endpoint = "http://127.0.0.1:" .. tostring(port)
  open_tab("Dev Tunnel → " .. label, {
    devtunnel_bin(), "connect", entry.tunnel_id,
  })
  put_rex_host(label, endpoint)
  return { label = label, tunnel_id = entry.tunnel_id, endpoint = endpoint }
end

-- Actions -----------------------------------------------------------------

rex.action{
  name = "devtunnel_status",
  title = "Dev Tunnel: Status",
  description = "Show signed-in Dev Tunnels user, host tunnel ID, and saved remote servers.",
  category = "Dev Tunnel",
  run = function(ctx, args)
    local user = current_user()
    local saved = trim(read_file(TUNNEL_FILE) or "")
    local valid = saved ~= "" and tunnel_exists(saved)
    local hosts = read_hosts()
    local host_names = {}
    for name in pairs(hosts) do table.insert(host_names, name) end
    table.sort(host_names)
    return {
      user = user,
      host_tunnel = saved ~= "" and saved or nil,
      host_tunnel_valid = valid,
      saved_hosts = host_names,
    }
  end,
}

rex.action{
  name = "devtunnel_share",
  title = "Dev Tunnel: Share This Server",
  description = "Share this Rex server over an owner-only Microsoft Dev Tunnel.",
  category = "Dev Tunnel",
  args = { port = "number?", expiration = "string?", socket = "string?" },
  run = function(ctx, args)
    local user = current_user()
    local port = math.floor(args.port or DEFAULT_PORT)
    local socket = args.socket or server_socket()
    if not exists(SERVE_SH) then
      error("missing helper script: " .. SERVE_SH, 0)
    end
    local tid = ensure_tunnel(port, args.expiration)
    open_tab(SHARE_LABEL, {
      SERVE_SH, devtunnel_bin(), tid, tostring(port), socket,
    })
    return {
      sharing = true,
      user = user,
      tunnel_id = tid,
      port = port,
      copied = copy_to_clipboard(tid),
    }
  end,
}

rex.action{
  name = "devtunnel_stop_share",
  title = "Dev Tunnel: Stop Sharing This Server",
  description = "Stop the local bridge and Dev Tunnel host tab.",
  category = "Dev Tunnel",
  run = function(ctx, args)
    close_windows_labelled(SHARE_LABEL)
  end,
}

rex.action{
  name = "devtunnel_delete_tunnel",
  title = "Dev Tunnel: Delete Host Tunnel",
  description = "Stop sharing and permanently delete this machine's saved Dev Tunnel.",
  category = "Dev Tunnel",
  run = function(ctx, args)
    close_windows_labelled(SHARE_LABEL)
    local saved = trim(read_file(TUNNEL_FILE) or "")
    if saved == "" then
      return { deleted = false, note = "no saved host tunnel" }
    end
    rex.exec({ devtunnel_bin(), "delete", saved, "-f" }, { timeout = 20 })
    os.remove(TUNNEL_FILE)
    return { deleted = true, tunnel_id = saved }
  end,
}

rex.action{
  name = "devtunnel_connect",
  title = "Dev Tunnel: Connect to a Server…",
  description = "Connect to another Rex server shared over Dev Tunnels and add it to your hosts.",
  category = "Dev Tunnel",
  args = { label = "string?", tunnel_id = "string?", port = "number?" },
  run = function(ctx, args)
    current_user()
    local hosts = read_hosts()
    local label = args.label
    if not label then
      local items = {}
      for name, h in pairs(hosts) do
        table.insert(items, {
          id = name,
          title = name,
          icon = "server",
          detail = h.tunnel_id .. " (127.0.0.1:" .. tostring(h.port or DEFAULT_PORT) .. ")",
        })
      end
      table.sort(items, function(a, b) return a.id < b.id end)
      local picked = rex.ui.pick{
        title = "Connect to a server",
        placeholder = "Pick a saved server, or type a new name",
        items = items,
        allow_other = true,
      }
      if picked == nil then return end
      label = type(picked) == "table" and trim(picked.text) or picked
    end
    if label == "" then error("a name is required", 0) end

    local entry = hosts[label]
    local tid = args.tunnel_id
    if not entry and not tid then
      tid = rex.ui.input{
        title = "Dev Tunnel ID for " .. label,
        placeholder = "e.g. adjective-noun-1234567.usw2",
        confirm = "Connect",
      }
      if tid == nil then return end
    end
    if tid then
      tid = trim(tid)
      if not tid:match("^[%w%-%.]+$") then
        error("invalid Dev Tunnel ID", 0)
      end
      local port = args.port and math.floor(args.port) or (entry and entry.port) or DEFAULT_PORT
      entry = { tunnel_id = tid, port = port }
      hosts[label] = entry
      write_hosts(hosts)
    end
    return connect(label, entry)
  end,
}

rex.action{
  name = "devtunnel_forget",
  title = "Dev Tunnel: Forget a Server…",
  description = "Remove a saved Dev Tunnel server and close its forwarding tab.",
  category = "Dev Tunnel",
  args = { label = "string?" },
  run = function(ctx, args)
    local hosts = read_hosts()
    local label = args.label
    if not label then
      local items = {}
      for name in pairs(hosts) do table.insert(items, name) end
      table.sort(items)
      label = rex.ui.pick{ title = "Forget which server?", items = items }
      if label == nil then return end
    end
    hosts[label] = nil
    write_hosts(hosts)
    close_windows_labelled("Dev Tunnel → " .. label)
    local list = rex.call("hosts.list") or {}
    for _, h in ipairs(list.hosts or {}) do
      if h.label == label then rex.call("hosts.remove", { id = h.id }) end
    end
  end,
}

return M
