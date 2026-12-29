local M = {}

local IS_WINDOWS = package.config:sub(1, 1) == "\\"
local SEP = IS_WINDOWS and "\\" or "/"

local function trim(s)
  return (tostring(s or ""):gsub("^%s+", ""):gsub("%s+$", ""))
end

local function local_transport(transport)
  if transport == "named_pipe" then return "pipe" end
  if transport == "pipe" or transport == "unix" then return transport end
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
  local HELPER_BIN = opts.helper or (plugin_dir() .. SEP .. (IS_WINDOWS and "rex-dev-tunnel.exe" or "rex-dev-tunnel"))

  local function devtunnel_bin()
    if opts.devtunnel then return opts.devtunnel end
    if IS_WINDOWS then return "devtunnel.exe" end
    local home = os.getenv("HOME") or ""
    for _, p in ipairs({ home .. "/bin/devtunnel", "/opt/homebrew/bin/devtunnel", "/usr/local/bin/devtunnel", "/usr/bin/devtunnel" }) do
      if exists(p) then return p end
    end
    return "devtunnel"
  end

  local function run_helper(subargs, timeout)
    if not exists(HELPER_BIN) then
      error("devtunnel: missing helper binary " .. HELPER_BIN .. " (run install.sh or install.ps1)", 0)
    end
    local argv = { HELPER_BIN, "--json" }
    if opts.devtunnel then
      table.insert(argv, "--devtunnel")
      table.insert(argv, opts.devtunnel)
    end
    for _, a in ipairs(subargs) do
      table.insert(argv, tostring(a))
    end
    local r, err = rex.exec(argv, { timeout = timeout or 35 })
    if r == nil then
      error("devtunnel: could not run " .. HELPER_BIN .. " (" .. tostring(err) .. ")", 0)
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

  local function open_login_tab(command)
    if type(command) ~= "table" or #command == 0 then
      command = { devtunnel_bin(), "user", "login", "-e" }
    end
    local _, err = rex.session.new_window{
      window_label = "Dev Tunnel Sign In",
      focus = true,
      layout = rex.layout.block{
        flavor = "com.superlogical.terminal.shell",
        options = {
          command = command,
          exit = { on_completion = false },
        },
      },
    }
    if err ~= nil then error("devtunnel: " .. tostring(err), 0) end
  end

  local function prompt_sign_in(res)
    local choice = rex.ui.pick{
      title = "Sign In",
      placeholder = "Select",
      items = {
        { id = "login", title = "Sign in", detail = "Entra ID (browser)" },
        { id = "cancel", title = "Cancel" },
      },
    }
    if choice == "login" then
      open_login_tab(res and res.sign_in)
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
      local transport = local_transport(l.transport)
      if transport and l.addresses and l.addresses[1] then
        if transport == wanted and l.primary then return transport, l.addresses[1] end
        if not fb_addr then fb_tr, fb_addr = transport, l.addresses[1] end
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
        if p.transport and not local_transport(p.transport) then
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

  local function copy_to_clipboard(text)
    if not text or text == "" then return false end
    local candidates = IS_WINDOWS
      and { { "clip.exe" } }
      or { { "/usr/bin/pbcopy" }, { "wl-copy" }, { "xclip", "-selection", "clipboard" } }
    for _, argv in ipairs(candidates) do
      local r = rex.exec(argv, { stdin = text, timeout = 5 })
      if r and r.ok then return true end
    end
    return false
  end

  local function is_interactive_ui(ctx)
    local o = ctx and ctx.origin
    return o == "palette" or o == "key"
  end

  local function queue_gui_action(ctx, action, args)
    if rex.client and type(rex.client.queue) == "function" then
      local ok, result, err = pcall(rex.client.queue, action, args)
      if ok and result ~= false and err == nil then return true end
    end
    if not ctx or not ctx.client_id then return false end
    local params = {
      client_id = ctx.client_id,
      action = action,
      timeout_ms = 5000,
    }
    if args ~= nil then params.args = args end
    local ok, res, err = pcall(rex.call, "client.perform", params)
    return ok and res ~= nil and err == nil
  end

  local function try_gui_host_action(ctx, action, label)
    local args = (label and label ~= "") and { host = label } or nil
    return queue_gui_action(ctx, action, args)
  end

  local function show_copy_dialog(ctx, endpoint, copied, can_open_add)
    if copied == nil then copied = copy_to_clipboard(endpoint) end
    local items = {
      { id = "add", title = "Add Remote Host…", detail = "Paste URL" },
      { id = "done", title = "Done", detail = "In sidebar" },
    }
    -- Opening Add Remote Host uses the same GUI request that just failed, so offer only the manual step.
    if can_open_add == false then
      items = { { id = "done", title = "Done", detail = "Open Add Remote Host… and paste URL" } }
    end
    local next_step = rex.ui.pick{
      title = copied and "URL Copied" or "Tunnel URL",
      placeholder = tostring(endpoint),
      items = items,
    }
    if next_step == "add" then
      return queue_gui_action(ctx, "client.host.add", nil)
    end
    return false
  end

  rex.action{
    name = "devtunnel_share",
    title = "Microsoft Dev Tunnels: Share",
    description = "Share this Rex server over a private, owner-only Microsoft Dev Tunnel.",
    category = "Microsoft Dev Tunnels",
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
      if res.error == "auth_required" then return prompt_sign_in(res) end
      if not res.ok then error("devtunnel: " .. (res.message or "share failed"), 0) end
      local display_name = res.name or "this computer"
      local user_part = res.user and (" as " .. res.user) or ""
      res.message = "Sharing '" .. display_name .. "'" .. user_part .. ". On your other computer, run 'Microsoft Dev Tunnels: Connect to a Computer…'."
      if is_interactive_ui(ctx) then
        rex.ui.pick{
          title = "Sharing",
          placeholder = "Esc to close",
          items = {
            { id = "host", title = display_name, detail = "Port " .. tostring(res.port) },
            { id = "user", title = "Account", detail = res.user or "Signed in" },
            { id = "next", title = "Next", detail = "Connect from client" },
          },
        }
      end
      return res
    end,
  }

  rex.action{
    name = "devtunnel_stop_share",
    title = "Microsoft Dev Tunnels: Stop Sharing",
    description = "Stop sharing this Rex server and close its local bridge.",
    category = "Microsoft Dev Tunnels",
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
    title = "Microsoft Dev Tunnels: Connect…",
    description = "List your Rex computers over Microsoft Dev Tunnels and connect to one.",
    category = "Microsoft Dev Tunnels",
    args = { tunnel_id = "string?", name = "string?" },
    run = function(ctx, args)
      assert_local_context(ctx)
      local tid, name = args.tunnel_id, args.name
      if not tid then
        local listing = run_helper({ "list-machines" }, 25)
        if listing.error == "auth_required" then return prompt_sign_in(listing) end
        if not listing.ok then error("devtunnel: " .. (listing.message or "failed to list machines"), 0) end
        local machines = listing.machines or {}
        if #machines == 0 then
          if is_interactive_ui(ctx) then
            rex.ui.pick{
              title = "No Hosts",
              placeholder = "Esc to close",
              items = { { id = "none", title = "No hosts online", detail = "Run Share on host" } },
            }
          end
          return { ok = false, note = "No other Rex computers found. Run 'Microsoft Dev Tunnels: Share This Computer' on the host first." }
        end
        local by_id, items = {}, {}
        for _, m in ipairs(machines) do
          by_id[m.tunnel_id] = m
          local badge = m.online and (m.connected and "Connected" or "Online") or "Offline"
          table.insert(items, { id = m.tunnel_id, title = m.name, icon = "server", detail = badge })
        end
        local picked = rex.ui.pick{ title = "Connect", placeholder = "Choose host", items = items }
        if picked == nil or not by_id[picked] then return end
        tid, name = by_id[picked].tunnel_id, by_id[picked].name
      end

      local cmd = { "connect", "--tunnel-id", tid }
      if name and trim(name) ~= "" then
        table.insert(cmd, "--name")
        table.insert(cmd, trim(name))
      end
      local res = run_helper(cmd, 35)
      if res.error == "auth_required" then return prompt_sign_in(res) end
      if not res.ok then error("devtunnel: " .. (res.message or "connect failed"), 0) end

      local label = res.name or name or tid
      local rex_label = put_rex_host(label, res.endpoint, res.host_id)
      res.rex_host_label = rex_label
      res.copied = copy_to_clipboard(res.endpoint)
      local clip_note = res.copied and " (copied to clipboard)" or ""
      res.message = "Tunnel ready for '" .. rex_label .. "' at " .. tostring(res.endpoint) .. clip_note .. "."
      res.gui_connected = try_gui_host_action(ctx, "client.host.connect", rex_label)
      if not res.gui_connected and is_interactive_ui(ctx) then
        show_copy_dialog(ctx, res.endpoint, res.copied, false)
      end
      return res
    end,
  }

  rex.action{
    name = "devtunnel_disconnect",
    title = "Microsoft Dev Tunnels: Disconnect…",
    description = "Stop forwarding for a computer, optionally forgetting its saved state.",
    category = "Microsoft Dev Tunnels",
    args = { tunnel_id = "string?", forget = "boolean?" },
    run = function(ctx, args)
      assert_local_context(ctx)
      local st = run_helper({ "status", "--fast" }, 15)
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
        if #items == 0 then return { ok = true, note = "No Microsoft Dev Tunnels connections to disconnect." } end
        tid = rex.ui.pick{ title = "Disconnect", placeholder = "Choose host", items = items }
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
    title = "Microsoft Dev Tunnels: Status",
    description = "Show sign-in state, active tunnels, and recent errors.",
    category = "Microsoft Dev Tunnels",
    run = function(ctx, args)
      local st = run_helper({ "status", "--fast" }, 15)
      if not is_interactive_ui(ctx) then return st end
      local items, endpoints = {}, {}
      local acct = (st.authenticated and st.user and st.user ~= "") and st.user or "Not signed in"
      table.insert(items, { id = "acct", title = "Account", detail = acct })
      local h = st.host or {}
      if h.sharing then
        table.insert(items, { id = "host", title = "Sharing", detail = ((h.name and h.name ~= "") and h.name or "host") .. " :" .. tostring(h.port) })
      else
        local herr = (h.last_error and h.last_error ~= "") and h.last_error or "Not sharing"
        table.insert(items, { id = "host", title = "Sharing", detail = herr })
      end
      local conns = st.connections or {}
      if #conns == 0 then
        table.insert(items, { id = "none", title = "Connections", detail = "None" })
      else
        for _, c in ipairs(conns) do
          local port = tonumber(c.local_port) or 0
          local id = "conn:" .. tostring(c.tunnel_id)
          local ep = (c.connected and port > 0) and ("http://127.0.0.1:" .. tostring(port)) or "Disconnected"
          if c.connected and port > 0 then endpoints[id] = ep end
          table.insert(items, {
            id = id,
            title = (c.name and c.name ~= "") and c.name or tostring(c.tunnel_id),
            detail = ep,
          })
        end
      end
      local dp = st.device_policy or {}
      local dp_detail = dp.supported and (dp.allowed and "Allowed" or ((dp.error and dp.error ~= "") and dp.error or "Blocked")) or "Rex 1.0.2+ only"
      table.insert(items, { id = "dp", title = "Device Policy", detail = dp_detail })
      local lim = st.limits or {}
      local lim_detail = (type(lim.tunnels) == "number") and (tostring(lim.tunnels) .. " / " .. tostring(lim.max_tunnels or 10) .. " tunnels") or "Unavailable"
      if lim.limit_warning and lim.limit_warning ~= "" then lim_detail = lim_detail .. " (limit hit)" end
      table.insert(items, { id = "limits", title = "Limits", detail = lim_detail })
      local picked = rex.ui.pick{ title = "Dev Tunnels", placeholder = "Enter copies URL", items = items }
      if endpoints[picked] then
        show_copy_dialog(ctx, endpoints[picked])
      end
      return st
    end,
  }

end

return M
