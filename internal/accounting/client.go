package accounting
import("context";"bytes";"encoding/json";"net/http";"net/url";"strings";"errors";"time";"io")
type Client struct{BaseURL,NodeID,Token string; Spool *Spool; Registry *Registry}
type Reservation struct{ID string; SubscriptionID string; Bytes int64; Unlimited bool; ExpiresAt time.Time}
func(c Client) call(ctx context.Context,path string,input map[string]any,status int,out any)error{
 u,err:=url.Parse(c.BaseURL);if err!=nil||u.Scheme!="https"||u.Hostname()==""||u.User!=nil||u.RawQuery!=""||u.Fragment!=""||len(c.Token)<32||c.NodeID==""{return errors.New("invalid accounting configuration")}
 input["node_id"]=c.NodeID
 raw,err:=json.Marshal(input);if err!=nil{return err}
 req,err:=http.NewRequestWithContext(ctx,"POST",strings.TrimRight(c.BaseURL,"/")+"/api/v1/internal/network/proxy/"+path,bytes.NewReader(raw));if err!=nil{return err}
 req.Header.Set("Authorization","Bearer "+c.Token);req.Header.Set("Content-Type","application/json")
 h:=http.Client{Timeout:5*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 resp,err:=h.Do(req);if err!=nil{return errors.New("accounting unavailable")};defer resp.Body.Close()
 if resp.StatusCode!=status{return errors.New("accounting rejected")}
 if out!=nil{b,err:=io.ReadAll(io.LimitReader(resp.Body,16385));if err!=nil||len(b)>16384{return errors.New("invalid accounting response")};return json.Unmarshal(b,out)}
 return nil
}
func(c Client) Reserve(ctx context.Context,user,password string,n int64)(Reservation,error){
 var r Reservation
 err:=c.call(ctx,"usage/reserve",map[string]any{"username":user,"password":password,"bytes":n},201,&r)
 if err==nil&&(r.ID==""||r.SubscriptionID==""||r.Bytes<=0||r.Bytes>n||!r.ExpiresAt.After(time.Now())){err=errors.New("invalid allowance")}
 return r,err
}
func(c Client) Settle(ctx context.Context,id string,up,down int64)error{return c.call(ctx,"usage/settle",map[string]any{"reservation_id":id,"upload_bytes":up,"download_bytes":down},204,nil)}

type SessionReport struct {
 SessionID,ReservationID,ClientIP string
 ConnectedAt time.Time
 UploadBytes,DownloadBytes int64
 Closed bool
}
func(c Client) RegisterNode(ctx context.Context,region string)error{
 return c.call(ctx,"nodes/register",map[string]any{"region":region},204,nil)
}
func(c Client) ReportSession(ctx context.Context,r SessionReport)error{
 return c.call(ctx,"sessions/report",map[string]any{"report":r},204,nil)
}

type Command struct{CommandID string `json:"commandId"`; SessionID string `json:"agentSessionId"`}
func(c Client) PollCommands(ctx context.Context)([]Command,error){
 var out struct{Commands []Command `json:"commands"`}
 err:=c.call(ctx,"sessions/commands",map[string]any{},200,&out)
 return out.Commands,err
}
func(c Client) Acknowledge(ctx context.Context,id string,success bool)error{
 return c.call(ctx,"sessions/ack",map[string]any{"command_id":id,"success":success},204,nil)
}
func(c Client) RunCommands(ctx context.Context)error{
 if c.Registry==nil{return errors.New("missing tunnel registry")}
 ticker:=time.NewTicker(2*time.Second);defer ticker.Stop()
 for{select{case <-ctx.Done():return ctx.Err();case <-ticker.C:
 commands,err:=c.PollCommands(ctx);if err!=nil{return err}
 for _,cmd:=range commands{
  deadline,end:=context.WithTimeout(ctx,25*time.Second)
  success,err:=c.Registry.Disconnect(deadline,cmd.SessionID);end()
  if err!=nil{return err}
  if err=c.Acknowledge(ctx,cmd.CommandID,success);err!=nil{return err}
 }
 }}
}
