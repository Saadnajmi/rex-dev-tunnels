local M = {}

local IS_WINDOWS = package.config:sub(1, 1) == "\\"
local SEP = IS_WINDOWS and "\\" or "/"

local function trim(s)
  return (tostring(s or ""):gsub("^%s+", ""):gsub("%s+$", ""))
end

local function exists(path)
  local f = io.open(path, "r")
  if f then f:close() return true end
  return false
end

local function plugin_dir()
  local src = debug.getinfo(1, "S").source
  if src and src:sub(1, 1) == "@" then
    local dir = src:sub(2):match("^(.*)[/\\][^/\\]+$")
    if dir then return dir end
  end
  if IS_WINDOWS then
    local appdata = os.getenv("APPDATA") or ((os.getenv("USERPROFILE") or "") .. "\\AppData\\Roaming")
    return appdata .. "\\rex\\plugins\\devtunnel"
  end
  local xdg = os.getenv("XDG_CONFIG_HOME")
  local root = (xdg and xdg ~= "") and (xdg .. "/rex") or ((os.getenv("HOME") or "") .. "/.config/rex")
  return root .. "/plugins/devtunnel"
end

function M.setup(opts)
  opts = opts or {}
  local HELPER_PY = opts.helper or (plugin_dir() .. SEP .. "rex_dev_tunnel.py")
  local cached_python = nil

  local function python_cmd()
    if cached_python then
      local copy = {}
      for i, v in ipairs(cached_python) do copy[i] = v end
      return copy
    end
    if opts.python then
      cached_python = type(opts.python) == "table" and opts.python or { opts.python }
    elseif IS_WINDOWS then
      local r = rex.exec({ "py", "-3", "--version" }, { timeout = 5 })
      cached_python = (r and r.ok) and { "py", "-3" } or { "python" }
    else
      for _, p in ipairs({ "/opt/homebrew/bin/python3", "/usr/local/bin/python3", "/usr/bin/python3" }) do
        if exists(p) then cached_python = { p } break end
      end
      if not cached_python then cached_python = { "python3" } end
    end
    return python_cmd()
  end

  local function devtunnel_bin()
    if opts.devtunnel then return opts.devtunnel end
    if IS_WINDOWS then return "devtunnel.exe" end
    for _, p in ipairs({ "/opt/homebrew/bin/devtunnel", "/usr/local/bin/devtunnel", "/usr/bin/devtunnel" }) do
      if exists(p) then return p end
    end
    return "devtunnel"
  end

  local function run_helper(subargs, timeout)
    if not exists(HELPER_PY) then
      error("devtunnel: missing helper " .. HELPER_PY .. " (run install.sh or install.ps1)", 0)
    end
    local argv = python_cmd()
    table.insert(argv, HELPER_PY)
    if opts.devtunnel then
      table.insert(argv, "--devtunnel")
      table.insert(argv, opts.devtunnel)
    end
    for _, a in ipairs(subargs) do
      table.insert(argv, tostring(a))
    end
    local r, err = rex.exec(argv, { timeout = timeout or 35 })
    if r == nil then
      error("devtunnel: could not run python (" .. tostring(err) .. "); install Python 3 or set opts.python", 0)
    end
    local out = trim(r.stdout)
    if out ~= "" then
      local ok_dec, decoded = pcall(rex.json.decode, out)
      if ok_dec and type(decoded) == "table" then return decoded end
    end
    if not r.ok then
      error("devtunnel: " .. trim(r.stderr ~= "" and r.stderr or r.stdout), 0)
    end
    return { ok = true, raw = out }
  end

  local function open_login_tab()
    local _, err = rex.session.new_window{
      window_label = "Dev Tunnel Sign In",
      focus = true,
      layout = rex.layout.block{
        flavor = "com.superlogical.terminal.shell",
        options = {
          command = { devtunnel_bin(), "user", "login", "-e" },
          exit = { on_completion = false },
        },
      },
    }
    if err ~= nil then error("devtunnel: " .. tostring(err), 0) end
  end

  local function prompt_sign_in()
    local choice = rex.ui.pick{
      title = "Sign in to Microsoft Dev Tunnels",
      placeholder = "Choose an action",
      items = {
        { id = "login", title = "Sign in with Microsoft", detail = "Opens browser sign-in (Entra ID)" },
        { id = "cancel", title = "Cancel" },
      },
    }
    if choice == "login" then
      open_login_tab()
      return { ok = false, note = "Complete browser sign-in, then run the action again." }
    end
    return { ok = false, note = "Sign-in canceled." }
  end

  local function local_server_endpoint()
    local status, err = rex.call("server.status")
    if status == nil then error(err, 0) end
    local wanted = IS_WINDOWS and "pipe" or "unix"
    local fb_tr, fb_addr
    for _, l in ipairs(status.listeners or {}) do
      if (l.transport == "unix" or l.transport == "pipe") and l.addresses and l.addresses[1] then
        if l.transport == wanted and l.primary then return l.transport, l.addresses[1] end
        if not fb_addr then fb_tr, fb_addr = l.transport, l.addresses[1] end
      end
    end
    if fb_addr then return fb_tr, fb_addr end
    error("this Rex server has no local Unix socket or named pipe to share", 0)
  end

  local function assert_local_context(ctx)
    if ctx and ctx.server ~= nil then
      error("devtunnel: run this action on your local Rex server, not on a remote host", 0)
    end
    if not ctx or not ctx.client_id then return end
    local res = rex.call("client.list")
    for _, c in ipairs((res and res.clients) or {}) do
      if c.client_id == ctx.client_id then
        local p = c.principal or {}
        if p.transport and p.transport ~= "unix" and p.transport ~= "pipe" then
          error("devtunnel: run this action from a local Rex client, not a remote session", 0)
        end
        return
      end
    end
  end

  local function is_loopback_host(h)
    local eps = h and h.endpoints
    return type(eps) == "table" and eps[1] ~= nil and tostring(eps[1]):match("^http://127%.0%.0%.1:%d+$") ~= nil
  end

  local function put_rex_host(label, endpoint, host_id)
    local list = rex.call("hosts.list") or {}
    local target_label, existing_id, clash = label, nil, false
    for _, h in ipairs(list.hosts or {}) do
      if is_loopback_host(h) and ((host_id and h.host_id == host_id) or h.label:lower() == label:lower()) then
        existing_id, target_label = h.id, h.label
        break
      elseif h.label:lower() == label:lower() then
        clash = true
      end
    end
    if not existing_id and clash then
      target_label = label .. " (DevTunnel)"
      for _, h in ipairs(list.hosts or {}) do
        if is_loopback_host(h) and h.label:lower() == target_label:lower() then
          existing_id = h.id
          break
        end
      end
    end
    local host = { label = target_label, endpoints = { endpoint }, icon = "link" }
    if host_id and host_id ~= "" then host.host_id = host_id end
    if existing_id then host.id = existing_id end
    local _, err = rex.call("hosts.put", { host = host })
    if err ~= nil then error(err, 0) end
    return target_label
  end

  local function remove_rex_host(label)
    if not label or label == "" then return end
    local list = rex.call("hosts.list") or {}
    local suffixed = (label .. " (DevTunnel)"):lower()
    for _, h in ipairs(list.hosts or {}) do
      if is_loopback_host(h) and (h.label:lower() == label:lower() or h.label:lower() == suffixed) then
        rex.call("hosts.remove", { id = h.id })
      end
    end
  end

  local function try_gui_host_action(ctx, action, label)
    if not ctx or not ctx.client_id or not label or label == "" then return false end
    local ok, res, err = pcall(rex.call, "client.perform", {
      client_id = ctx.client_id,
      action = action,
      args = { host = label },
      timeout_ms = 5000,
    })
    return ok and res ~= nil and err == nil
  end

  rex.action{
    name = "devtunnel_share",
    title = "Dev Tunnel: Share This Computer",
    description = "Share this Rex server over a private, owner-only Microsoft Dev Tunnel.",
    category = "Dev Tunnel",
    args = { name = "string?", port = "number?" },
    run = function(ctx, args)
      assert_local_context(ctx)
      local transport, sock = local_server_endpoint()
      local cmd = { "share", "--transport", transport, "--socket", sock }
      if args.name and trim(args.name) ~= "" then
        table.insert(cmd, "--name")
        table.insert(cmd, trim(args.name))
      end
      if args.port then
        table.insert(cmd, "--port")
        table.insert(cmd, tostring(math.floor(args.port)))
      end
      local res = run_helper(cmd, 35)
      if res.error == "auth_required" then return prompt_sign_in() end
      if not res.ok then error("devtunnel: " .. (res.message or "share failed"), 0) end
      return res
    end,
  }

  rex.action{
    name = "devtunnel_stop_share",
    title = "Dev Tunnel: Stop Sharing This Computer",
    description = "Stop sharing this Rex server and close its local bridge.",
    category = "Dev Tunnel",
    args = { delete_tunnel = "boolean?" },
    run = function(ctx, args)
      local cmd = { "unshare" }
      if args.delete_tunnel then table.insert(cmd, "--delete-tunnel") end
      local res = run_helper(cmd, 25)
      if not res.ok then error("devtunnel: " .. (res.message or "unshare failed"), 0) end
      return res
    end,
  }

  rex.action{
    name = "devtunnel_connect",
    title = "Dev Tunnel: Connect to a Computer…",
    description = "List your Rex computers over Dev Tunnels and connect to one.",
    category = "Dev Tunnel",
    args = { tunnel_id = "string?", name = "string?" },
    run = function(ctx, args)
      assert_local_context(ctx)
      local tid, name = args.tunnel_id, args.name
      if not tid then
        local listing = run_helper({ "list-machines" }, 25)
        if listing.error == "auth_required" then return prompt_sign_in() end
        if not listing.ok then error("devtunnel: " .. (listing.message or "failed to list machines"), 0) end
        local machines = listing.machines or {}
        if #machines == 0 then
          return { ok = false, note = "No other Rex computers found. Run 'Dev Tunnel: Share This Computer' on the host first." }
        end
        local by_id, items = {}, {}
        for _, m in ipairs(machines) do
          by_id[m.tunnel_id] = m
          local badge = m.online and (m.connected and "Connected" or "Online") or "Offline"
          table.insert(items, { id = m.tunnel_id, title = m.name, icon = "server", detail = badge })
        end
        local picked = rex.ui.pick{ title = "Connect to a computer", placeholder = "Choose a computer", items = items }
        if picked == nil or not by_id[picked] then return end
        tid, name = by_id[picked].tunnel_id, by_id[picked].name
      end

      local cmd = { "connect", "--tunnel-id", tid }
      if name and trim(name) ~= "" then
        table.insert(cmd, "--name")
        table.insert(cmd, trim(name))
      end
      local res = run_helper(cmd, 35)
      if res.error == "auth_required" then return prompt_sign_in() end
      if not res.ok then error("devtunnel: " .. (res.message or "connect failed"), 0) end

      local label = res.name or name or tid
      local rex_label = put_rex_host(label, res.endpoint, res.host_id)
      res.rex_host_label = rex_label
      res.gui_connected = try_gui_host_action(ctx, "client.host.connect", rex_label)
      return res
    end,
  }

  rex.action{
    name = "devtunnel_disconnect",
    title = "Dev Tunnel: Disconnect from a Computer…",
    description = "Stop forwarding for a computer, optionally forgetting its saved state.",
    category = "Dev Tunnel",
    args = { tunnel_id = "string?", forget = "boolean?" },
    run = function(ctx, args)
      assert_local_context(ctx)
      local st = run_helper({ "status" }, 15)
      if not st.ok then error("devtunnel: " .. (st.message or "status failed"), 0) end
      local conns = st.connections or {}
      local tid, label, forget = args.tunnel_id, nil, args.forget
      if not tid then
        local items, names = {}, {}
        for _, c in ipairs(conns) do
          if forget or c.connected then
            names[c.tunnel_id] = c.name
            table.insert(items, {
              id = c.tunnel_id,
              title = c.name or c.tunnel_id,
              detail = c.connected and "Connected" or "Disconnected",
            })
          end
        end
        if #items == 0 then return { ok = true, note = "No Dev Tunnel connections to disconnect." } end
        tid = rex.ui.pick{ title = "Disconnect which computer?", items = items }
        if tid == nil then return end
        label = names[tid]
      end
      if label then
        try_gui_host_action(ctx, "client.host.disconnect", label)
        remove_rex_host(label)
      end
      local cmd = { "disconnect", "--tunnel-id", tid }
      if forget then table.insert(cmd, "--forget") end
      local res = run_helper(cmd, 20)
      if not res.ok then error("devtunnel: " .. (res.message or "disconnect failed"), 0) end
      if res.name and not label then
        try_gui_host_action(ctx, "client.host.disconnect", res.name)
        remove_rex_host(res.name)
      end
      return res
    end,
  }

  rex.action{
    name = "devtunnel_status",
    title = "Dev Tunnel: Status",
    description = "Show sign-in state, installed tools, active tunnels, and recent errors.",
    category = "Dev Tunnel",
    run = function(ctx, args)
      return run_helper({ "status" }, 20)
    end,
  }
end

return M
