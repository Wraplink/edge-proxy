package accounting
import("context";"sync";"errors")
type activeTunnel struct{cancel context.CancelFunc;done chan struct{}}
type Registry struct{mu sync.Mutex;active map[string]*activeTunnel}
func(r *Registry) Add(id string,cancel context.CancelFunc)(func(),error){
 r.mu.Lock();defer r.mu.Unlock()
 if id==""||cancel==nil{return nil,errors.New("invalid tunnel")}
 if r.active==nil{r.active=make(map[string]*activeTunnel)}
 if _,ok:=r.active[id];ok{return nil,errors.New("duplicate tunnel")}
 t:=&activeTunnel{cancel:cancel,done:make(chan struct{})};r.active[id]=t
 var once sync.Once
 return func(){once.Do(func(){r.mu.Lock();defer r.mu.Unlock();delete(r.active,id);close(t.done)})},nil
}
func(r *Registry) Disconnect(ctx context.Context,id string)(bool,error){
 r.mu.Lock();t:=r.active[id];r.mu.Unlock()
 if t==nil{return false,nil}
 t.cancel()
 select{case <-t.done:return true,nil;case <-ctx.Done():return false,ctx.Err()}
}
