package httpconnect

import (
 "bufio"
 "context"
 "io"
 "net"
 "net/http"
 "net/http/httptest"
 "strings"
 "testing"
 "time"
)
func TestAuthentication(t *testing.T){
 s:=Server{Context:context.Background(),HandshakeTimeout:time.Second,Authenticate:func(context.Context,string,string)bool{return false},Dial:func(context.Context,string)(net.Conn,error){panic("unexpected dial")}}
 r:=httptest.NewRequest("CONNECT","example.com:443",nil)
 w:=httptest.NewRecorder()
 s.ServeHTTP(w,r)
 if w.Code!=407 || w.Header().Get("Proxy-Authenticate")==""{t.Fatalf("unexpected response %d",w.Code)}
}
func TestTunnel(t *testing.T){
 ctx,cancel:=context.WithCancel(context.Background());defer cancel()
 s:=Server{Context:ctx,HandshakeTimeout:time.Second,Authenticate:func(_ context.Context,u,p string)bool{return u=="u"&&p=="p"},Dial:func(_ context.Context,a string)(net.Conn,error){
 if a!="example.com:443"{t.Errorf("unexpected target %s",a)}
 x,y:=net.Pipe()
 go func(){defer y.Close();b:=make([]byte,4);if _,err:=io.ReadFull(y,b);err==nil{y.Write(b)}}()
 return x,nil
 }}
 ts:=httptest.NewServer(s);defer ts.Close()
 c,err:=net.Dial("tcp",strings.TrimPrefix(ts.URL,"http://"));if err!=nil{t.Fatal(err)};defer c.Close()
 c.SetDeadline(time.Now().Add(3*time.Second))
 _,err=io.WriteString(c,"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic dTpw\r\n\r\nping")
 if err!=nil{t.Fatal(err)}
 br:=bufio.NewReader(c)
 resp,err:=http.ReadResponse(br,&http.Request{Method:"CONNECT"});if err!=nil{t.Fatal(err)}
 if resp.StatusCode!=200{t.Fatalf("status %d",resp.StatusCode)}
 b:=make([]byte,4);if _,err:=io.ReadFull(br,b);err!=nil||string(b)!="ping"{t.Fatalf("echo %q %v",b,err)}
}
