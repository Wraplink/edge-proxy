package socks5

import (
 "context"
 "io"
 "net"
 "testing"
 "time"
 "bytes"
)
func exchange(t *testing.T,c net.Conn,send,want []byte){
 t.Helper()
 if _,err:=c.Write(send);err!=nil{t.Fatal(err)}
 got:=make([]byte,len(want))
 if _,err:=io.ReadFull(c,got);err!=nil{t.Fatal(err)}
 if !bytes.Equal(got,want){t.Fatalf("got %v want %v",got,want)}
}
func TestAuthenticationRequired(t *testing.T){
 a,b:=net.Pipe();defer a.Close();a.SetDeadline(time.Now().Add(time.Second))
 s:=Server{HandshakeTimeout:time.Second,Authenticate:func(context.Context,string,string)bool{return false},Dial:func(context.Context,string)(net.Conn,error){panic("unexpected dial")}}
 go s.Handle(context.Background(),b)
 exchange(t,a,[]byte{5,1,0},[]byte{5,255})
}
func TestInvalidCredentials(t *testing.T){
 a,b:=net.Pipe();defer a.Close();a.SetDeadline(time.Now().Add(time.Second))
 s:=Server{HandshakeTimeout:time.Second,Authenticate:func(context.Context,string,string)bool{return false},Dial:func(context.Context,string)(net.Conn,error){panic("unexpected dial")}}
 go s.Handle(context.Background(),b)
 exchange(t,a,[]byte{5,1,2},[]byte{5,2})
 exchange(t,a,[]byte{1,1,'u',1,'p'},[]byte{1,1})
}
func TestConnect(t *testing.T){
 a,b:=net.Pipe();defer a.Close();a.SetDeadline(time.Now().Add(3*time.Second))
 ctx,cancel:=context.WithCancel(context.Background());defer cancel()
 s:=Server{HandshakeTimeout:2*time.Second,Authenticate:func(_ context.Context,u,p string)bool{return u=="u"&&p=="p"},Dial:func(_ context.Context,address string)(net.Conn,error){
 if address!="example.com:443"{t.Errorf("unexpected address %s",address)}
 x,y:=net.Pipe()
 go func(){defer y.Close();buf:=make([]byte,4);if _,err:=io.ReadFull(y,buf);err==nil{y.Write(buf)}}()
 return x,nil
 }}
 go s.Handle(ctx,b)
 exchange(t,a,[]byte{5,1,2},[]byte{5,2})
 exchange(t,a,[]byte{1,1,'u',1,'p'},[]byte{1,0})
 req:=append([]byte{5,1,0,3,11},[]byte("example.com")...)
 req=append(req,1,187)
 exchange(t,a,req,[]byte{5,0,0,1,0,0,0,0,0,0})
 exchange(t,a,[]byte("ping"),[]byte("ping"))
}
