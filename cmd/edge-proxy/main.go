package main

import (
 "context"
 "github.com/Wraplink/edge-proxy/internal/accounting"
 "crypto/tls"
 "strings"
 "encoding/json"
 "errors"
 "fmt"
 "log"
 "net"
 "net/http"
 "net/netip"
 "os"
 "os/signal"
 "sync"
 "syscall"
 "time"

 "github.com/Wraplink/edge-proxy/internal/auth"
 "github.com/Wraplink/edge-proxy/internal/config"
 "github.com/Wraplink/edge-proxy/internal/controlplane"
 "github.com/Wraplink/edge-proxy/internal/policy"
 "github.com/Wraplink/edge-proxy/internal/resolver"
 "github.com/Wraplink/edge-proxy/internal/proxy/socks5"
 "github.com/Wraplink/edge-proxy/internal/proxy/httpconnect"
)

type limitedListener struct{net.Listener; slots chan struct{}}
type limitedConn struct{net.Conn; release func(); once sync.Once}
func(c *limitedConn)Close()error{err:=c.Conn.Close();c.once.Do(c.release);return err}
func(c *limitedConn)CloseWrite()error{if w,ok:=c.Conn.(interface{CloseWrite()error});ok{return w.CloseWrite()};return errors.New("half close unsupported")}
func(l limitedListener)Accept()(net.Conn,error){
 for {
  c,err:=l.Listener.Accept();if err!=nil{return nil,err}
  select{case l.slots<-struct{}{}:return &limitedConn{Conn:c,release:func(){<-l.slots}},nil;default:c.Close()}
 }
}
func run()error{
 c,err:=config.Load();if err!=nil{return err}
 production:=os.Getenv("EDGE_PROXY_AUTH_TOKEN")!=""
 var authenticate func(context.Context,string,string)bool
 var authorize func(context.Context,string,string)(auth.Grant,error)
 var usage *accounting.Client
 var tlsConfig *tls.Config
 if production {
  base:=strings.TrimRight(os.Getenv("EDGE_PROXY_BACKEND_URL"),"/")
  token:=os.Getenv("EDGE_PROXY_AUTH_TOKEN")
  if !strings.HasPrefix(base,"https://")||len(token)<32||os.Getenv("EDGE_PROXY_NETWORK_CONTROL_KEY")==""{return errors.New("production backend credentials required")}
  cert,err:=tls.LoadX509KeyPair(os.Getenv("EDGE_PROXY_TLS_CERT_FILE"),os.Getenv("EDGE_PROXY_TLS_KEY_FILE"));if err!=nil{return err}
  tlsConfig=&tls.Config{Certificates:[]tls.Certificate{cert},MinVersion:tls.VersionTLS12,NextProtos:[]string{"http/1.1"}}
  backend:=auth.Backend{URL:base+"/api/v1/internal/network/proxy/authenticate",NodeID:c.NodeID,Token:token}
  authorize=backend.Validate
  spoolDir:=os.Getenv("EDGE_PROXY_USAGE_SPOOL_DIR")
  if spoolDir==""{return errors.New("production usage spool directory required")}
  usage=&accounting.Client{BaseURL:base,NodeID:c.NodeID,Token:token,Spool:&accounting.Spool{Dir:spoolDir},Registry:&accounting.Registry{}}
 }else{
 // Static credentials are development-only; never bind them publicly.
 for _,a:=range []string{c.SOCKSListen,c.HTTPListen}{
  h,_,_:=net.SplitHostPort(a);ip,err:=netip.ParseAddr(h);if err!=nil||!ip.IsLoopback(){return errors.New("development listeners must use loopback")}
 }
 a,err:=auth.NewStatic(os.Getenv("EDGE_PROXY_DEV_USERNAME"),os.Getenv("EDGE_PROXY_DEV_PASSWORD"));if err!=nil{return err};authenticate=a.Authenticate
 }
 ctx,stop:=signal.NotifyContext(context.Background(),os.Interrupt,syscall.SIGTERM);defer stop()
 ctx,cancel:=context.WithCancel(ctx);defer cancel()
 if usage!=nil{
  if err:=usage.Spool.Replay(ctx,*usage);err!=nil{return fmt.Errorf("usage recovery: %w",err)}
  if err:=usage.RegisterNode(ctx,c.Region);err!=nil{return fmt.Errorf("proxy registration: %w",err)}
  go func(){if err:=usage.RunCommands(ctx);err!=nil&&ctx.Err()==nil{log.Printf("proxy command polling failed: %v",err);cancel()}}()
  go func(){
   ticker:=time.NewTicker(10*time.Second);defer ticker.Stop()
   for{select{
   case <-ctx.Done():return
   case <-ticker.C:
    if err:=usage.RegisterNode(ctx,c.Region);err!=nil{log.Printf("proxy heartbeat failed: %v",err);cancel();return}
   }}
  }()
 }
 var current func()*policy.Engine
 if base:=os.Getenv("EDGE_PROXY_BACKEND_URL");base!="" {
  store:=&policy.Store{}
  backend:=controlplane.Backend{BaseURL:base,Key:os.Getenv("EDGE_PROXY_NETWORK_CONTROL_KEY"),Store:store,TTL:5*time.Minute}
  if err:=backend.Sync(ctx);err!=nil{return fmt.Errorf("initial policy sync: %w",err)}
  current=store.Current
  go func(){_ = backend.Run(ctx,10*time.Second,func(err error){log.Printf("policy refresh failed: %v",err)})}()
 }else{
  raw,err:=os.ReadFile(os.Getenv("EDGE_PROXY_POLICY_FILE"));if err!=nil{return err}
  var rules []policy.Rule
  if err:=json.Unmarshal(raw,&rules);err!=nil{return err}
  if rules==nil{return errors.New("policy file must contain an array")}
  p,err:=policy.New(rules);if err!=nil{return err}
  current=func()*policy.Engine{return p}
 }
 dns:=&net.Resolver{PreferGo:true,Dial:func(ctx context.Context,network,address string)(net.Conn,error){return (&net.Dialer{}).DialContext(ctx,network,c.DNSAddress)}}
 d:=resolver.Dialer{Policy:current,Resolver:dns,Timeout:c.DialTimeout}
 sl,err:=net.Listen("tcp",c.SOCKSListen);if err!=nil{return err};defer sl.Close()
 hl,err:=net.Listen("tcp",c.HTTPListen);if err!=nil{return err};defer hl.Close()
 if tlsConfig!=nil {sl=tls.NewListener(sl,tlsConfig.Clone());hl=tls.NewListener(hl,tlsConfig.Clone())}
 slots:=make(chan struct{},c.MaxConnections)
 socks:=socks5.Server{Authenticate:authenticate,Authorize:authorize,Accounting:usage,Dial:d.DialContext,HandshakeTimeout:c.HandshakeTimeout}
 hs:=&http.Server{Handler:httpconnect.Server{Authenticate:authenticate,Authorize:authorize,Accounting:usage,Dial:d.DialContext,Context:ctx,HandshakeTimeout:c.HandshakeTimeout},ReadHeaderTimeout:c.HandshakeTimeout,IdleTimeout:30*time.Second,MaxHeaderBytes:16384}
 errs:=make(chan error,2)
 var wg sync.WaitGroup
 go func(){
  l:=limitedListener{sl,slots}
  for{conn,err:=l.Accept();if err!=nil{errs<-err;return};wg.Add(1);go func(){defer wg.Done();socks.Handle(ctx,conn)}()}
 }()
 go func(){errs<-hs.Serve(limitedListener{hl,slots})}()
 log.Printf("proxy started: node=%s region=%s production=%t",c.NodeID,c.Region,production)
 var result error
 select{case <-ctx.Done():case err:=<-errs:result=fmt.Errorf("listener stopped: %w",err)}
 cancel();sl.Close();hs.Close()
 // Wait for accept loop before waiting for its handlers.
 if result==nil{<-errs;<-errs}else{<-errs}
 wg.Wait()
 return result
}
func main(){if err:=run();err!=nil{log.Fatal(err)}}
