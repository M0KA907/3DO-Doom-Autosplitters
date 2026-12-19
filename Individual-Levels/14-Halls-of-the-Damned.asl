// IL - 14 Halls of the Damned
// Start: first registered movement. Finish: exit Halls of the Damned (map 14).
// RetroArch: disable Network Commands and restart. Reads local memory or a Wine snapshot.
// Verified profile: image base 0x70000, MiniLoop argument frame 0xDFED4.
state("LiveSplit") { }

startup
{
    refreshRate = 60;
    // Explicit profiles in the ZIP replace these values; zero follows the split file.
    vars.profileStart = 14U;
    vars.profileEnd = 14U;
    vars.individual = true;
    settings.Add("removeLoads", false, "Remove loading, wipes and intermissions from Game Time");
    settings.Add("anyStart", false, "Auto-start on any selected level (default: first level in split file)");
    settings.Add("bootReset", true, "Auto-reset when the emulator returns to a fresh boot");
    string runtime = Environment.GetEnvironmentVariable("WINE_HOST_XDG_RUNTIME_DIR")
        ?? Environment.GetEnvironmentVariable("XDG_RUNTIME_DIR");
    vars.sample = String.IsNullOrEmpty(runtime) ? null :
        @"Z:" + runtime.Replace('/', '\\') + @"\doom3do\sample";
    vars.lastStamp = 0L;
    vars.emulator = null;
    vars.ramBase = 0L;
    vars.byteOrder = 0;
    vars.nextProcessCheck = 0L;
    vars.nextScan = 0L;
    vars.source = "";
    vars.clock = System.Diagnostics.Stopwatch.StartNew();
    vars.received = -1000L;
    vars.parts = new Dictionary<uint, byte[]>();
    vars.valid = false;
    vars.loading = true;
    vars.seen = false;
    vars.lastMap = 0U;
    vars.armed = false;
    vars.armedMap = 0U;
    vars.menuArmed = false;
    vars.startView = null;
    vars.lastSplitMap = 0U;
    vars.finished = false;
    vars.doStart = false;
    vars.doSplit = false;
    vars.doReset = false;
}

update
{
    vars.doStart = false;
    vars.doSplit = false;
    vars.doReset = false;
    long now = vars.clock.ElapsedMilliseconds;
    try
    {
        if (vars.emulator != null && vars.emulator.HasExited)
        {
            vars.emulator.Dispose();
            vars.emulator = null;
            vars.source = "";
        }
        if (vars.emulator == null && now >= vars.nextProcessCheck)
        {
            vars.nextProcessCheck = now + 1000L;
            foreach (string name in new string[] { "4DO", "retroarch" })
            {
                if (name == "retroarch" && vars.sample != null) break;
                var processes = System.Diagnostics.Process.GetProcessesByName(name);
                foreach (var candidate in processes)
                {
                    bool use = !candidate.HasExited && vars.emulator == null &&
                        (name == "4DO" || processes.Length == 1);
                    if (use && name == "retroarch")
                    {
                        use = false;
                        foreach (System.Diagnostics.ProcessModule module in candidate.Modules)
                            if (String.Equals(module.ModuleName, "opera_libretro.dll", StringComparison.OrdinalIgnoreCase))
                                use = true;
                    }
                    if (use) vars.emulator = candidate;
                    else candidate.Dispose();
                }
                if (vars.emulator != null) break;
            }
        }
        string source = vars.emulator == null ? "local snapshot" : vars.emulator.ProcessName;
        bool direct4DO = String.Equals(source, "4DO", StringComparison.OrdinalIgnoreCase);
        if (vars.source != source)
        {
            vars.source = source;
            vars.parts.Clear();
            vars.valid = false;
            vars.loading = true;
            vars.armed = false;
            vars.menuArmed = false;
            vars.seen = false;
            vars.lastMap = 0U;
            vars.lastSplitMap = 0U;
            vars.finished = false;
            vars.received = -1000L;
            vars.nextScan = 0L;
            vars.ramBase = 0L;
            print("3DO DOOM: using " + source);
        }
        uint[] addresses = new uint[] { 0x742ECU, 0x741FCU, 0x8A880U, 0xDFED4U, 0x9E98CU, 0x8DD78U };
        int[] counts = new int[] {16,4,112,48,4,16};
        vars.valid = false;
        vars.parts.Clear();
        if (vars.emulator != null)
        {
            var emulator = (System.Diagnostics.Process)vars.emulator;
            if (vars.ramBase == 0L && now >= vars.nextScan)
            {
                vars.nextScan = now + 1000L;
                string[] signatures = new string[] {
                    "02 10 A0 E3 FC 00 1F E5 00 10 80 E5 0E F0 A0 E1",
                    "E3 A0 10 02 E5 1F 00 FC E5 80 10 00 E1 A0 F0 0E",
                    "10 02 E3 A0 00 FC E5 1F 10 00 E5 80 F0 0E E1 A0"
                };
                long found = 0L;
                foreach (var page in emulator.MemoryPages(direct4DO))
                {
                    long size = (long)page.RegionSize;
                    if (size < (direct4DO ? 16 : 2 * 1024 * 1024) || size > 64 * 1024 * 1024) continue;
                    var scanner = new SignatureScanner(emulator, page.BaseAddress, (int)size);
                    for (int order = 0; order < (direct4DO ? signatures.Length : 1); order++)
                    {
                        foreach (IntPtr match in scanner.ScanAll(new SigScanTarget(signatures[order]), 4))
                        {
                            long candidate = match.ToInt64() - 0x742EC;
                            if (candidate <= 0) continue;
                            if (!direct4DO && (candidate < page.BaseAddress.ToInt64() ||
                                candidate + 0x200000 > page.BaseAddress.ToInt64() + size)) continue;
                            byte[] pointer = emulator.ReadBytes(new IntPtr(candidate + 0x741FC), 4);
                            if (pointer == null || pointer.Length != 4) continue;
                            if (order == 1) Array.Reverse(pointer);
                            if (order == 2) { byte t=pointer[0]; pointer[0]=pointer[1]; pointer[1]=t; t=pointer[2]; pointer[2]=pointer[3]; pointer[3]=t; }
                            if (BitConverter.ToUInt32(pointer,0) != 0x8A8CCU) continue;
                            if (!direct4DO && found != 0L)
                            {
                                // A rewind or save buffer could contain the same game image.
                                found = -1L;
                                break;
                            }
                            found = candidate;
                            vars.byteOrder = order;
                            if (direct4DO) break;
                        }
                        if (found < 0L || (direct4DO && found != 0L)) break;
                    }
                    if (found < 0L || (direct4DO && found != 0L)) break;
                }
                if (found > 0L)
                {
                    vars.ramBase = found;
                    print("3DO DOOM: found " + source + " RAM at 0x" + found.ToString("X"));
                }
            }
            if (vars.ramBase != 0L)
            {
                for (int k=0;k<addresses.Length;k++)
                {
                    byte[] bytes = emulator.ReadBytes(new IntPtr((long)vars.ramBase + addresses[k]), counts[k]);
                    if (bytes == null || bytes.Length != counts[k]) { vars.ramBase=0L; vars.parts.Clear(); break; }
                    if (vars.byteOrder == 1) for (int i=0;i<bytes.Length;i+=4) Array.Reverse(bytes,i,4);
                    if (vars.byteOrder == 2) for (int i=0;i<bytes.Length;i+=2) {byte t=bytes[i];bytes[i]=bytes[i+1];bytes[i+1]=t;}
                    vars.parts[addresses[k]] = bytes;
                }
            }
        }
        else if (vars.sample != null && System.IO.File.Exists((string)vars.sample))
        {
            byte[] frame = System.IO.File.ReadAllBytes((string)vars.sample);
            long stamp = frame.Length == 208 ? BitConverter.ToInt64(frame, 0) : 0L;
            long utc = DateTime.UtcNow.Ticks / 10000L - 62135596800000L;
            if (stamp > vars.lastStamp && stamp <= utc && stamp > utc - 500L)
            {
                vars.lastStamp = stamp;
                int offset = 8;
                for (int k = 0; k < addresses.Length; k++)
                {
                    byte[] bytes = new byte[counts[k]];
                    Array.Copy(frame, offset, bytes, 0, bytes.Length);
                    vars.parts[addresses[k]] = bytes;
                    offset += bytes.Length;
                }
            }
        }

        if (vars.parts.Count == 6)
        {
            var parts = (Dictionary<uint, byte[]>)vars.parts;
            byte[] code = parts[0x742ECU];
            vars.valid = BitConverter.ToUInt32(code, 0) == 0xE3A01002U &&
                BitConverter.ToUInt32(code, 4) == 0xE51F00FCU &&
                BitConverter.ToUInt32(code, 8) == 0xE5801000U &&
                BitConverter.ToUInt32(code, 12) == 0xE1A0F00EU &&
                BitConverter.ToUInt32(parts[0x741FCU], 0) == 0x8A8CCU;
            if (vars.valid)
            {
                byte[] data = parts[0x8A880U];
                byte[] loop = parts[0xDFED4U];
                uint action = BitConverter.ToUInt32(data, 0x4C);
                uint map = BitConverter.ToUInt32(data, 0x54);
                bool demo = data[0x6B] != 0 || data[0x67] != 0;
                bool wipe = data[0x6F] != 0;
                bool gameplay = BitConverter.ToUInt32(loop, 0) == 0x7A3BCU &&
                    BitConverter.ToUInt32(loop, 4) == 0x7A418U &&
                    BitConverter.ToUInt32(loop, 8) == 0x7A240U &&
                    BitConverter.ToUInt32(loop, 12) == 0x7A340U;
                bool intermission = BitConverter.ToUInt32(loop, 0) == 0x74A18U &&
                    BitConverter.ToUInt32(loop, 4) == 0x74AF0U &&
                    BitConverter.ToUInt32(loop, 8) == 0x74AF4U &&
                    BitConverter.ToUInt32(loop, 12) == 0x74BECU;
                bool menu = BitConverter.ToUInt32(loop, 24) == 0x77CB0U &&
                    BitConverter.ToUInt32(loop, 28) == 0x77D04U &&
                    BitConverter.ToUInt32(loop, 32) == 0x77D08U &&
                    BitConverter.ToUInt32(loop, 36) == 0x77F20U;
                bool hasPlayer = BitConverter.ToUInt32(parts[0x9E98CU], 0) != 0;
                bool mapValid = map >= 1 && map <= 24;
                // Read the loaded file on every sample, so Open Splits also
                // switches episode boundaries without reloading the layout.
                string firstLevel = timer.Run.Count > 0 ? timer.Run[0].Name : "Hangar";
                string lastLevel = timer.Run.Count > 0 ? timer.Run[timer.Run.Count - 1].Name : "Dis";
                uint startMap = firstLevel == "Containment Area" ? 10U :
                    firstLevel == "Deimos Anomaly" ? 9U : firstLevel == "Hell Keep" ? 17U : 1U;
                uint finishMap = lastLevel == "Deimos Anomaly" ? 9U :
                    lastLevel == "Tower of Babel" ? 16U : 23U;
                if (vars.profileStart != 0U) startMap = vars.profileStart;
                if (vars.profileEnd != 0U) finishMap = vars.profileEnd;
                vars.loading = !gameplay || !hasPlayer || wipe || demo;
                if (!demo && mapValid && action <= 5)
                {
                    if (vars.menuArmed && !menu && gameplay && hasPlayer && !wipe &&
                        (map == startMap || settings["anyStart"]))
                    {
                        // DoWipe clears before the wipe runs. The renderer has already
                        // set the initial camera, and ticks stay at zero during the wipe.
                        byte[] view = parts[0x8DD78U];
                        uint viewX = BitConverter.ToUInt32(view, 0);
                        uint viewY = BitConverter.ToUInt32(view, 4);
                        uint viewAngle = BitConverter.ToUInt32(view, 12);
                        var startView = (Tuple<uint, uint, uint, uint>)vars.startView;
                        if (startView == null || startView.Item1 != map || BitConverter.ToUInt32(data, 0) == 0)
                            vars.startView = Tuple.Create(map, viewX, viewY, viewAngle);
                        else if (viewX != startView.Item2 || viewY != startView.Item3 || viewAngle != startView.Item4)
                        {
                            vars.doStart = true;
                            vars.menuArmed = false;
                            vars.lastSplitMap = 0U;
                            vars.finished = false;
                            print("3DO DOOM: first movement, level " + map);
                        }
                    }
                    // A single exit can remain visible for multiple samples.
                    if (gameplay && hasPlayer && action == 0 && !wipe && map != vars.lastSplitMap &&
                        (!vars.individual || map == startMap))
                    {
                        vars.armed = true;
                        vars.armedMap = map;
                    }
                    // The exit action persists during cleanup before intermission.
                    if (vars.armed && map == vars.armedMap && map != vars.lastSplitMap &&
                        ((!menu && (action == 2 || action == 3)) || intermission))
                    {
                        vars.doSplit = true;
                        vars.armed = false;
                        vars.lastSplitMap = map;
                        vars.finished = map == finishMap;
                        print("3DO DOOM: level " + map + " completed, action=" + action);
                    }
                }
                else if (!demo && map == 0 && vars.seen && vars.lastMap != 0 && !vars.finished)
                {
                    vars.doReset = settings["bootReset"];
                    vars.armed = false;
                    vars.lastSplitMap = 0U;
                }
                if (menu && !demo) { vars.menuArmed = true; vars.armed = false; vars.startView = null; }
                if (demo) { vars.armed = false; vars.menuArmed = false; }
                vars.lastMap = map;
                vars.seen = true;
                vars.received = now;
            }
            else { vars.ramBase = 0L; vars.loading = true; vars.armed = false; vars.menuArmed = false; }
        }
    }
    catch (System.IO.IOException)
    {
        vars.valid = false;
        vars.loading = true;
        vars.armed = false;
        vars.menuArmed = false;
    }
    catch (System.ComponentModel.Win32Exception)
    {
        vars.ramBase = 0L;
        vars.valid = false;
        vars.loading = true;
        vars.armed = false;
        vars.menuArmed = false;
    }
    catch (System.InvalidOperationException)
    {
        if (vars.emulator != null) vars.emulator.Dispose();
        vars.emulator = null;
        vars.ramBase = 0L;
        vars.valid = false;
        vars.loading = true;
        vars.armed = false;
        vars.menuArmed = false;
    }
    if (now - vars.received > 500)
    {
        vars.loading = true;
        vars.valid = false;
        vars.armed = false;
        vars.menuArmed = false;
    }
    return true;
}

start { return vars.valid && vars.doStart; }
split { return vars.valid && vars.doSplit; }
reset { return vars.valid && vars.doReset; }
isLoading { return settings["removeLoads"] && vars.loading; }
shutdown { if (vars.emulator != null) vars.emulator.Dispose(); }
