package policy

import (
 "testing"
 "time"
)
func TestStore(t *testing.T){
 var s Store
 if s.Current()!=nil{t.Fatal("unexpected initial policy")}
 rules:=[]Rule{{Domain:"blocked.example",Action:Rejected}}
 if err:=s.Replace(2,rules,time.Hour);err!=nil{t.Fatal(err)}
 if err:=s.Replace(1,[]Rule{},time.Hour);err==nil{t.Fatal("rollback accepted")}
 if err:=s.Replace(2,[]Rule{},time.Hour);err==nil{t.Fatal("conflict accepted")}
 if err:=s.Replace(2,rules,time.Hour);err!=nil{t.Fatal(err)}
 r,err:=s.Current().Evaluate("blocked.example")
 if err!=nil||r.Action!=Rejected{t.Fatal("blocked rule lost")}
 if err:=s.Replace(3,[]Rule{},time.Hour);err!=nil{t.Fatal(err)}
 r,err=s.Current().Evaluate("blocked.example")
 if err!=nil||r.Action!=Normal{t.Fatal("update not applied")}
 old:=s.current.Load()
 s.current.Store(&snapshot{engine:old.engine,revision:old.revision,expires:time.Now().Add(-time.Second)})
 if s.Current()!=nil{t.Fatal("expired policy accepted")}
}
