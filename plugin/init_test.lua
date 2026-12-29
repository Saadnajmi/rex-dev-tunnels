local plugin = "plugin" .. package.config:sub(1, 1) .. "init.lua"

local function check_share(platform, listeners, principal_transport, transport, address)
  local share
  local invoked = false
  local env = setmetatable({
    package = { config = platform },
    io = { open = function() return { close = function() end } end },
    rex = {
      action = function(action)
        if action.name == "devtunnel_share" then share = action.run end
      end,
      call = function(method)
        if method == "client.list" then
          return { clients = { { client_id = "test", principal = { transport = principal_transport } } } }
        end
        assert(method == "server.status", method)
        return { listeners = listeners }
      end,
      exec = function(argv)
        local expected = { "fake-helper", "--json", "share", "--transport", transport, "--socket", address }
        assert(table.concat(argv, "\0") == table.concat(expected, "\0"), table.concat(argv, " "))
        invoked = true
        return { ok = true, stdout = "" }
      end,
    },
  }, { __index = _G })
  assert(loadfile(plugin, "t", env))().setup({ helper = "fake-helper" })
  local ok, result = pcall(share, { client_id = "test" }, {})
  if transport then
    assert(ok, result)
    assert(result.ok and invoked)
  else
    assert(not ok and result:find("local Rex client", 1, true) and not invoked)
  end
end

local pipe = [[\\.\pipe\rex test]]
local unix = { transport = "unix", primary = true, addresses = { "/tmp/rex test.sock" } }
local named_pipe = { transport = "named_pipe", primary = true, addresses = { pipe } }
check_share("\\", { unix, named_pipe }, "pipe", "pipe", pipe)
check_share("\\", { named_pipe }, "named_pipe", "pipe", pipe)
check_share("\\", { { transport = "pipe", addresses = { pipe } } }, "pipe", "pipe", pipe)
check_share("/", { named_pipe, unix }, "unix", "unix", unix.addresses[1])
check_share("\\", { named_pipe }, "tcp")

local function check_connect(can_queue)
  local connect, saved, queued, prompted, offered
  local endpoint = "http://127.0.0.1:9001"
  local env = setmetatable({
    io = { open = function() return { close = function() end } end },
    rex = {
      action = function(action)
        if action.name == "devtunnel_connect" then connect = action.run end
      end,
      exec = function(argv)
        return { ok = true, stdout = argv[1] == "fake-helper" and "result" or "" }
      end,
      json = { decode = function()
        return { ok = true, name = "Computer", host_id = "peer", endpoint = endpoint }
      end },
      call = function(method, args)
        if method == "hosts.list" then
          return { hosts = {
            { id = "saved", label = "My desktop", host_id = "peer", endpoints = { "http://127.0.0.1:9000" } },
          } }
        end
        assert(method == "hosts.put", method)
        saved = args.host
      end,
      client = { queue = function(action, args)
        if not can_queue then error("client unavailable") end
        queued = { action, args, saved }
      end },
      ui = { pick = function(dialog)
        prompted = dialog.placeholder
        offered = dialog.items
        return "done"
      end },
    },
  }, { __index = _G })
  assert(loadfile(plugin, "t", env))().setup({ helper = "fake-helper" })
  local result = connect({ origin = "palette" }, { tunnel_id = "test" })
  assert(saved.id == "saved" and saved.endpoints[1] == endpoint)
  if can_queue then
    assert(not prompted, "Connect should not prompt for a duplicate host")
    assert(queued[1] == "client.host.connect" and queued[2].host == "My desktop" and queued[3] == saved)
  else
    assert(not result.gui_connected and prompted == endpoint)
    for _, item in ipairs(offered) do
      assert(item.id ~= "add", "Fallback should not offer Add Remote Host after the GUI request failed")
    end
  end
end

check_connect(true)
check_connect(false)
