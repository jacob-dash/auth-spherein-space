' Runs the sphere-auth gateway with no console window. Used by the "SphereAuth" scheduled task.
' Waits for node to exit and passes its exit code back, so restart-on-failure works.
Set sh = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
dir = fso.GetParentFolderName(fso.GetParentFolderName(WScript.ScriptFullName))
logs = sh.ExpandEnvironmentStrings("%LOCALAPPDATA%") & "\sphere-auth"
If Not fso.FolderExists(logs) Then fso.CreateFolder(logs)
sh.CurrentDirectory = dir
cmd = "cmd /c """"C:\Program Files\nodejs\node.exe"" --experimental-sqlite --disable-warning=ExperimentalWarning src\server.js >> """ & logs & "\gateway.log"" 2>&1"""
WScript.Quit sh.Run(cmd, 0, True)
