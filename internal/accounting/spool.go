package accounting

import (
 "context"
 "encoding/json"
 "errors"
 "os"
 "path/filepath"
 "regexp"
)

type Settlement struct {
 ID string
 Upload, Download int64
}
type Spool struct { Dir string }
var validID=regexp.MustCompile("^[0-9a-fA-F-]{36}$")
func(s Spool) Save(v Settlement)error{
 if !validID.MatchString(v.ID)||v.Upload<0||v.Download<0{return errors.New("invalid settlement")}
 if err:=os.MkdirAll(s.Dir,0700);err!=nil{return err}
 b,err:=json.Marshal(v);if err!=nil{return err}
 f,err:=os.CreateTemp(s.Dir,".pending-");if err!=nil{return err}
 defer os.Remove(f.Name());defer f.Close()
 if _,err=f.Write(b);err!=nil{return err}
 if err=f.Sync();err!=nil{return err}
 if err=f.Close();err!=nil{return err}
 if err=os.Rename(f.Name(),filepath.Join(s.Dir,v.ID+".json"));err!=nil{return err}
 return s.sync()
}
func(s Spool) sync()error{
 d,err:=os.Open(s.Dir);if err!=nil{return err};defer d.Close();return d.Sync()
}
func(s Spool) Remove(id string)error{
 if !validID.MatchString(id){return errors.New("invalid settlement ID")}
 if err:=os.Remove(filepath.Join(s.Dir,id+".json"));err!=nil&&!os.IsNotExist(err){return err}
 return s.sync()
}
// Replay is intended for startup before listeners accept new tunnels.
func(s Spool) Replay(ctx context.Context,c Client)error{
 if err:=os.MkdirAll(s.Dir,0700);err!=nil{return err}
 entries,err:=os.ReadDir(s.Dir);if err!=nil{return err}
 for _,e:=range entries{
  if filepath.Ext(e.Name())!=".json"{continue}
  if !e.Type().IsRegular(){return errors.New("invalid outbox entry")}
  info,err:=e.Info();if err!=nil{return err};if info.Size()>4096{return errors.New("oversized outbox entry")}
  b,err:=os.ReadFile(filepath.Join(s.Dir,e.Name()));if err!=nil{return err}
  var v Settlement
  if json.Unmarshal(b,&v)!=nil||!validID.MatchString(v.ID)||e.Name()!=v.ID+".json"||v.Upload<0||v.Download<0{return errors.New("invalid outbox entry")}
  if err=c.Settle(ctx,v.ID,v.Upload,v.Download);err!=nil{return err}
  if err=s.Remove(v.ID);err!=nil{return err}
 }
 return nil
}
