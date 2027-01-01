using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Net.NetworkInformation;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;
using System.Windows.Forms;

class Yvpn : Form {
    readonly bool host;
    readonly TextBox profile=new TextBox(), url=new TextBox(), clientName=new TextBox(), log=new TextBox();
    readonly ComboBox adapters=new ComboBox();
    readonly Button start=new Button(), stop=new Button(), install=new Button(), enroll=new Button(), browse=new Button(), recover=new Button(), diagnose=new Button();
    readonly Label status=new Label();
    Process worker;
    string requestPath, stopPath;
    bool closing;
    List<Control> idleControls=new List<Control>();
    public Yvpn(bool isHost) {
        host=isHost;
        Text=host ? "YVPN Home Host v6" : "YVPN Client v6";
        Size=new Size(810,700); MinimumSize=new Size(810,700); StartPosition=FormStartPosition.CenterScreen;
        BackColor=Color.FromArgb(19,25,37); ForeColor=Color.White; Font=new Font("Segoe UI",10);
        var title=new Label {Text=host ? "Your home connection, remotely" : "Connect through your home PC", Font=new Font("Segoe UI",21,FontStyle.Bold), AutoSize=true, Location=new Point(24,20)}; Controls.Add(title);
        AddLabel(host ? "Leave this app open while clients are connected." : "Import your own pairing file and paste the current host URL.",24,64);
        AddLabel(host ? "Home internet adapter" : "Normal Wi-Fi / Ethernet adapter",24,108);
        adapters.SetBounds(24,133,742,28); adapters.DropDownStyle=ComboBoxStyle.DropDownList;
        foreach(var a in NetworkInterface.GetAllNetworkInterfaces()) if(a.OperationalStatus==OperationalStatus.Up && a.NetworkInterfaceType!=NetworkInterfaceType.Loopback && !a.Name.StartsWith("YVPN",StringComparison.OrdinalIgnoreCase)) adapters.Items.Add(a.Name);
        if(adapters.Items.Count>0) adapters.SelectedIndex=0; Controls.Add(adapters); idleControls.Add(adapters);
        AddLabel(host ? "Name for the next client" : "Client pairing file (.yvpn)",24,176);
        if(host) { clientName.SetBounds(24,201,530,28); clientName.Text="Laptop1"; Controls.Add(clientName); idleControls.Add(clientName); }
        else { profile.SetBounds(24,201,530,28); Controls.Add(profile); idleControls.Add(profile); }
        Configure(host ? enroll : browse, host ? "Create client file" : "Browse...",566,198,200);
        if(host) enroll.Click+=delegate { using(var d=new SaveFileDialog { Filter="YVPN pairing file|*.yvpn", FileName=clientName.Text+".yvpn", OverwritePrompt=true }) if(d.ShowDialog()==DialogResult.OK) { profile.Text=d.FileName; Run("Enroll"); } };
        else browse.Click+=delegate { using(var d=new OpenFileDialog { Filter="YVPN pairing file|*.yvpn" }) if(d.ShowDialog()==DialogResult.OK) profile.Text=d.FileName; };
        AddLabel(host ? "Current public URL (appears after Start)" : "Current public URL from the host",24,244);
        url.SetBounds(24,269,742,28); url.ReadOnly=host; Controls.Add(url); if(!host) idleControls.Add(url);
        Configure(start,host ? "Start host" : "Connect",24,315,170); start.Click+=delegate { Run(host ? "Host" : "Client"); };
        Configure(stop,"Disconnect / Stop",206,315,180); stop.Enabled=false; idleControls.Remove(stop); stop.Click+=delegate { RequestStop(); };
        var copy=new Button(); Configure(copy,"Copy URL",398,315,170); idleControls.Remove(copy); copy.Click+=delegate { if(url.Text.Length>0) Clipboard.SetText(url.Text); };
        status.SetBounds(24,360,742,26); status.Text="Ready"; Controls.Add(status);
        log.SetBounds(24,397,742,166); log.Anchor=AnchorStyles.Left|AnchorStyles.Right|AnchorStyles.Top|AnchorStyles.Bottom; log.Multiline=true; log.ReadOnly=true; log.ScrollBars=ScrollBars.Vertical; log.BackColor=Color.FromArgb(10,15,24); log.ForeColor=Color.FromArgb(182,222,210); log.Font=new Font("Consolas",9); Controls.Add(log);
        Configure(install,"Install dependencies",24,578,185); Configure(recover,"Recover network",221,578,172); Configure(diagnose,"Diagnostics",405,578,155);
        foreach(var b in new[]{install,recover,diagnose}) b.Anchor=AnchorStyles.Left|AnchorStyles.Bottom;
        install.Click+=delegate { Run("Install"); }; recover.Click+=delegate { Run("Recover"); }; diagnose.Click+=delegate { Run("Diagnose"); };
        var wireguard=new Button(); Configure(wireguard,"Get WireGuard",572,578,194); wireguard.Anchor=AnchorStyles.Left|AnchorStyles.Bottom; wireguard.Click+=delegate { Process.Start(new ProcessStartInfo("https://www.wireguard.com/install/"){UseShellExecute=true}); };
        FormClosing+=delegate(object sender,FormClosingEventArgs e) { if(worker!=null && !worker.HasExited) { e.Cancel=true; closing=true; RequestStop(); status.Text="Stopping and restoring network settings..."; } };
        Append("Install dependencies on each PC and install WireGuard once. Administrator access is required.");
    }
    void AddLabel(string text,int x,int y) { Controls.Add(new Label {Text=text,AutoSize=true,Location=new Point(x,y)}); }
    void Configure(Button b,string text,int x,int y,int width) { b.Text=text; b.SetBounds(x,y,width,36); b.FlatStyle=FlatStyle.Flat; b.BackColor=Color.FromArgb(40,59,82); b.ForeColor=Color.White; Controls.Add(b); idleControls.Add(b); }
    void Append(string text) {
        if(IsDisposed) return;
        if(InvokeRequired) { BeginInvoke(new Action<string>(Append),text); return; }
        if(String.IsNullOrEmpty(text)) return;
        log.AppendText(text+Environment.NewLine);
        var m=Regex.Match(text,@"URL: (https://[a-z0-9-]+\.trycloudflare\.com)"); if(m.Success) url.Text=m.Groups[1].Value;
        if(text.Contains("Connected. Public IPv4:")) status.Text=text.Substring(text.IndexOf("Connected."));
        if(text.Contains("MANUAL SHARING:")) status.Text="Waiting for Internet Sharing - follow the log instructions";
        if(text.Contains("ERROR:")) status.Text="Failed - see log";
    }
    void RequestStop() { if(stopPath!=null) { File.WriteAllText(stopPath,"stop"); stop.Enabled=false; status.Text="Stopping and restoring network settings..."; } }
    void Run(string action) {
        if(worker!=null && !worker.HasExited) return;
        if((action=="Client" || action=="Host") && adapters.SelectedItem==null) { Append("Select a connected network adapter."); return; }
        if(action=="Client" && (!File.Exists(profile.Text) || String.IsNullOrWhiteSpace(url.Text))) { Append("Choose the client file and enter the host URL first."); return; }
        var root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"YVPN"); Directory.CreateDirectory(root);
        var token=Guid.NewGuid().ToString("N"); requestPath=Path.Combine(root,token+".request.json"); stopPath=Path.Combine(root,token+".stop");
        var self=Process.GetCurrentProcess();
        var req=new Dictionary<string,object>{{"Action",action},{"Profile",profile.Text},{"URL",url.Text.Trim()},{"Name",clientName.Text.Trim()},{"Adapter",adapters.SelectedItem==null ? "" : adapters.SelectedItem.ToString()},{"StopFile",stopPath},{"ParentPid",self.Id},{"ParentStarted",self.StartTime.ToUniversalTime().Ticks.ToString()}};
        File.WriteAllText(requestPath,new JavaScriptSerializer().Serialize(req),new UTF8Encoding(false));
        var script=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"Engine.ps1");
        if(!File.Exists(script)) { Append("Engine.ps1 is missing. Extract the entire ZIP before opening the app."); return; }
        var psi=new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),@"WindowsPowerShell\v1.0\powershell.exe"),"-NoProfile -ExecutionPolicy Bypass -File \""+script+"\" -Request \""+requestPath+"\"") { UseShellExecute=false, CreateNoWindow=true, RedirectStandardOutput=true, RedirectStandardError=true };
        worker=new Process {StartInfo=psi,EnableRaisingEvents=true};
        worker.OutputDataReceived+=delegate(object s,DataReceivedEventArgs e) { Append(e.Data); }; worker.ErrorDataReceived+=delegate(object s,DataReceivedEventArgs e) { Append(e.Data); };
        worker.Exited+=delegate { if(!IsDisposed) BeginInvoke(new Action(Finished)); };
        foreach(var c in idleControls) c.Enabled=false; stop.Enabled=true; status.Text="Working..."; Append("--- "+action+" ---");
        try { worker.Start(); worker.BeginOutputReadLine(); worker.BeginErrorReadLine(); } catch(Exception ex) { Append(ex.Message); Finished(); }
    }
    void Finished() {
        foreach(var c in idleControls) c.Enabled=true; stop.Enabled=false;
        int code=worker!=null && worker.HasExited ? worker.ExitCode : 1;
        status.Text=code==0 ? "Ready - operation finished" : "Failed - see log";
        if(worker!=null) { worker.Dispose(); worker=null; }
        foreach(var p in new[]{requestPath,stopPath}) if(p!=null && File.Exists(p)) File.Delete(p);
        if(closing) Close();
    }
    [STAThread] static void Main(string[] args) {
        if(args.Length>0 && args[0]=="--self-test") { Console.WriteLine("YVPN GUI loaded successfully"); return; }
        Application.EnableVisualStyles(); Application.SetCompatibleTextRenderingDefault(false);
        bool host=Path.GetFileNameWithoutExtension(Application.ExecutablePath).IndexOf("Host",StringComparison.OrdinalIgnoreCase)>=0;
        using(var m=new System.Threading.Mutex(false,"Global\\YVPNGui")) {
            bool acquired; try { acquired=m.WaitOne(0); } catch(System.Threading.AbandonedMutexException) { acquired=true; }
            if(!acquired) { MessageBox.Show("YVPN is already open on this computer."); return; }
            try { Application.Run(new Yvpn(host)); } finally { m.ReleaseMutex(); }
        }
    }
}
