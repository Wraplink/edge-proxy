package auth

import (
 "context"
 "crypto/sha256"
 "crypto/subtle"
 "errors"
)
type Static struct { user, password [32]byte }
func NewStatic(user,password string)(*Static,error){
 if len(user)==0 || len(user)>255 || len(password)<24 || len(password)>255 {return nil,errors.New("invalid development credentials")}
 return &Static{user:sha256.Sum256([]byte(user)),password:sha256.Sum256([]byte(password))},nil
}
func (s *Static) Authenticate(ctx context.Context,user,password string)bool{
 if s==nil || ctx.Err()!=nil{return false}
 u,p:=sha256.Sum256([]byte(user)),sha256.Sum256([]byte(password))
 return subtle.ConstantTimeCompare(u[:],s.user[:]) & subtle.ConstantTimeCompare(p[:],s.password[:]) == 1
}
