package auth
import("context";"testing";"time";"errors")
func TestMaintainDenies(t *testing.T){
 for _,test:=range []struct{name string;renew func(context.Context)(Grant,error)}{
 {"backend unavailable",func(context.Context)(Grant,error){return Grant{},errors.New("unavailable")}},
 {"identity changed",func(context.Context)(Grant,error){return Grant{Allowed:true,UserID:"other",CredentialID:"c",ExpiresAt:time.Now().Add(time.Hour)},nil}},
 }{t.Run(test.name,func(t *testing.T){
 ctx,cancel:=Maintain(context.Background(),Grant{Allowed:true,UserID:"u",CredentialID:"c",ExpiresAt:time.Now().Add(80*time.Millisecond)},test.renew);defer cancel()
 select{case <-ctx.Done():case <-time.After(time.Second):t.Fatal("tunnel remained authorized")}
 })}
}
func TestMaintainRenews(t *testing.T){
 called:=make(chan struct{},1)
 ctx,cancel:=Maintain(context.Background(),Grant{Allowed:true,UserID:"u",CredentialID:"c",ExpiresAt:time.Now().Add(100*time.Millisecond)},func(context.Context)(Grant,error){called<-struct{}{};return Grant{Allowed:true,UserID:"u",CredentialID:"c",ExpiresAt:time.Now().Add(time.Hour)},nil});defer cancel()
 select{case <-called:case <-time.After(time.Second):t.Fatal("not renewed")}
 select{case <-ctx.Done():t.Fatal("valid tunnel canceled");case <-time.After(150*time.Millisecond):}
}
