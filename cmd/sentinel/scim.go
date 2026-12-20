package main

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type scimUser struct {
	Schemas []string `json:"schemas"`
	ID string `json:"id,omitempty"`
	ExternalID string `json:"externalId"`
	UserName string `json:"userName"`
	Active *bool `json:"active"`
	Meta map[string]any `json:"meta,omitempty"`
}
type scimGroup struct {
	Schemas []string `json:"schemas"`
	ID string `json:"id,omitempty"`
	DisplayName string `json:"displayName"`
	OrganizationID string `json:"organizationId"`
	Role string `json:"role"`
	Members []struct{Value string `json:"value"`} `json:"members"`
}

func scimAuth(r *http.Request) bool {
	want:=strings.TrimSpace(os.Getenv("SENTINEL_SCIM_BEARER_TOKEN"))
	raw:=strings.TrimSpace(r.Header.Get("Authorization"))
	if want==""||!strings.HasPrefix(raw,"Bearer "){return false}
	got:=strings.TrimSpace(strings.TrimPrefix(raw,"Bearer "))
	return len(got)==len(want)&&subtle.ConstantTimeCompare([]byte(got),[]byte(want))==1
}

func scimHandler(s *Store) http.HandlerFunc {
	return func(w http.ResponseWriter,r *http.Request){
		if !scimAuth(r){w.Header().Set("WWW-Authenticate","Bearer");write(w,401,map[string]string{"detail":"SCIM bearer token required"});return}
		path:=strings.TrimSuffix(r.URL.Path,"/")
		switch {
		case path=="/scim/v2/Users"&&r.Method==http.MethodPost:
			var in scimUser;if !decode(w,r,&in){return}
			in.ExternalID=strings.TrimSpace(in.ExternalID);in.UserName=strings.ToLower(strings.TrimSpace(in.UserName))
			issuer:=strings.TrimSpace(os.Getenv("SENTINEL_OIDC_ISSUER"))
			if issuer==""||in.ExternalID==""||in.UserName==""||!strings.Contains(in.UserName,"@"){write(w,400,map[string]string{"detail":"OIDC issuer must be configured and externalId (IdP subject) plus a valid userName email are required"});return}
			identityID:=tokenDigest(issuer+"\x00"+in.ExternalID)
			active:=true;if in.Active!=nil{active=*in.Active}
			tx,err:=s.db.Begin(r.Context());if err!=nil{serverError(w,err);return};defer tx.Rollback(r.Context())
			_,err=tx.Exec(r.Context(),`INSERT INTO oidc_identities(id,issuer,subject,email,email_verified) VALUES($1,$2,$3,$4,true)
				ON CONFLICT(issuer,subject) DO UPDATE SET email=EXCLUDED.email,email_verified=true,last_login_at=now()`,identityID,issuer,in.ExternalID,in.UserName)
			if err==nil{_,err=tx.Exec(r.Context(),"INSERT INTO scim_users(identity_id,user_name,active) VALUES($1,$2,$3) ON CONFLICT(identity_id) DO UPDATE SET user_name=EXCLUDED.user_name,active=EXCLUDED.active,updated_at=now()",identityID,in.UserName,active)}
			if err==nil&&!active{_,err=tx.Exec(r.Context(),"UPDATE organization_members SET status='suspended' WHERE subject=$1",identityID)}
			if err!=nil{serverError(w,err);return};if err=tx.Commit(r.Context());err!=nil{serverError(w,err);return}
			write(w,201,scimUser{Schemas:[]string{"urn:ietf:params:scim:schemas:core:2.0:User"},ID:identityID,ExternalID:in.ExternalID,UserName:in.UserName,Active:&active,Meta:map[string]any{"resourceType":"User","created":time.Now().UTC()}})
		case strings.HasPrefix(path,"/scim/v2/Users/")&&r.Method==http.MethodPatch:
			id:=strings.TrimPrefix(path,"/scim/v2/Users/");if id==""{write(w,400,map[string]string{"detail":"user ID required"});return}
			var in struct{Active *bool `json:"active"`};if !decode(w,r,&in){return};if in.Active==nil{write(w,400,map[string]string{"detail":"active is required"});return}
			status:="suspended";if *in.Active{status="active"}
			tag,err:=s.db.Exec(r.Context(),"UPDATE scim_users SET active=$2,updated_at=now() WHERE identity_id=$1",id,*in.Active);if err!=nil{serverError(w,err);return}
			if tag.RowsAffected()==0{write(w,404,map[string]string{"detail":"SCIM user not found"});return}
			if _,err=s.db.Exec(r.Context(),`UPDATE organization_members om SET status=$2 WHERE om.subject=$1 AND ($2='suspended' OR EXISTS (SELECT 1 FROM scim_group_members gm JOIN scim_groups g ON g.id=gm.group_id WHERE gm.identity_id=om.subject AND g.organization_id=om.organization_id))`,id,status);err!=nil{serverError(w,err);return}
			write(w,200,map[string]any{"id":id,"active":*in.Active})
		case path=="/scim/v2/Groups"&&r.Method==http.MethodPost:
			var in scimGroup;if !decode(w,r,&in){return}
			in.ID=clean(in.ID);in.OrganizationID=clean(in.OrganizationID);in.DisplayName=strings.TrimSpace(in.DisplayName);in.Role=strings.TrimSpace(in.Role)
			if in.ID==""||in.OrganizationID==""||in.DisplayName==""{write(w,400,map[string]string{"detail":"id, organizationId and displayName are required"});return}
			if in.Role!="org_admin"&&in.Role!="security_analyst"&&in.Role!="viewer"{write(w,400,map[string]string{"detail":"role must be org_admin, security_analyst or viewer"});return}
			tx,err:=s.db.Begin(r.Context());if err!=nil{serverError(w,err);return};defer tx.Rollback(r.Context())
			_,err=tx.Exec(r.Context(),"INSERT INTO scim_groups(id,organization_id,display_name,role) VALUES($1,$2,$3,$4)",in.ID,in.OrganizationID,in.DisplayName,in.Role)
			if err==nil{for _,m:=range in.Members{identity:=strings.TrimSpace(m.Value);if identity==""{err=pgx.ErrNoRows;break};memberTag,memberErr:=tx.Exec(r.Context(),`INSERT INTO scim_group_members(group_id,identity_id) SELECT $1,u.identity_id FROM scim_users u JOIN oidc_identities i ON i.id=u.identity_id WHERE u.identity_id=$2 AND u.active=true AND i.email_verified=true`,in.ID,identity);if memberErr!=nil{err=memberErr;break};if memberTag.RowsAffected()!=1{err=pgx.ErrNoRows;break};if _,err=tx.Exec(r.Context(),`INSERT INTO organization_members(organization_id,subject,role,status) VALUES($1,$2,$3,'active') ON CONFLICT(organization_id,subject) DO UPDATE SET role=EXCLUDED.role,status='active'`,in.OrganizationID,identity,in.Role);err!=nil{break}}}
			if err!=nil{serverError(w,err);return};if err=tx.Commit(r.Context());err!=nil{serverError(w,err);return}
			write(w,201,map[string]any{"schemas":[]string{"urn:ietf:params:scim:schemas:core:2.0:Group"},"id":in.ID,"displayName":in.DisplayName,"organizationId":in.OrganizationID,"role":in.Role,"members":in.Members})
		case strings.HasPrefix(path,"/scim/v2/Groups/")&&r.Method==http.MethodPut:
			id:=strings.TrimPrefix(path,"/scim/v2/Groups/");var in scimGroup;if !decode(w,r,&in){return}
			tx,err:=s.db.Begin(r.Context());if err!=nil{serverError(w,err);return};defer tx.Rollback(r.Context())
			var orgID,role string;if err=tx.QueryRow(r.Context(),"SELECT organization_id,role FROM scim_groups WHERE id=$1 FOR UPDATE",id).Scan(&orgID,&role);err!=nil{write(w,404,map[string]string{"detail":"group not found"});return}
			oldRows,oldErr:=tx.Query(r.Context(),"SELECT identity_id FROM scim_group_members WHERE group_id=$1",id)
			if oldErr!=nil{serverError(w,oldErr);return}
			oldIDs:=[]string{};for oldRows.Next(){var identity string;if oldErr=oldRows.Scan(&identity);oldErr!=nil{break};oldIDs=append(oldIDs,identity)};oldRows.Close()
			if oldErr==nil{_,oldErr=tx.Exec(r.Context(),"DELETE FROM scim_group_members WHERE group_id=$1",id)}
			if oldErr!=nil{serverError(w,oldErr);return}
			err=nil
			if err==nil{for _,m:=range in.Members{identity:=strings.TrimSpace(m.Value);memberTag,memberErr:=tx.Exec(r.Context(),"INSERT INTO scim_group_members(group_id,identity_id) SELECT $1,u.identity_id FROM scim_users u JOIN oidc_identities i ON i.id=u.identity_id WHERE u.identity_id=$2 AND u.active=true AND i.email_verified=true",id,identity);if memberErr!=nil{err=memberErr;break};if memberTag.RowsAffected()!=1{err=pgx.ErrNoRows;break};if _,err=tx.Exec(r.Context(),"INSERT INTO organization_members(organization_id,subject,role,status) VALUES($1,$2,$3,'active') ON CONFLICT(organization_id,subject) DO UPDATE SET role=EXCLUDED.role,status='active'",orgID,identity,role);err!=nil{break}}}
			if err==nil{for _,identity:=range oldIDs{present:=false;for _,m:=range in.Members{if strings.TrimSpace(m.Value)==identity{present=true;break}};if present{continue};_,err=tx.Exec(r.Context(),`UPDATE organization_members SET status='suspended' WHERE organization_id=$1 AND subject=$2 AND NOT EXISTS (SELECT 1 FROM scim_group_members gm JOIN scim_groups g ON g.id=gm.group_id WHERE g.organization_id=$1 AND gm.identity_id=$2)`,orgID,identity);if err!=nil{break}}}
			if err!=nil{serverError(w,err);return};if err=tx.Commit(r.Context());err!=nil{serverError(w,err);return};write(w,200,map[string]string{"id":id,"status":"updated"})
		default:
			w.Header().Set("Allow","POST, PATCH, PUT");write(w,405,map[string]string{"detail":"unsupported SCIM operation"})
		}
	}
}

func scimProvisioningEnabled() bool { return strings.TrimSpace(os.Getenv("SENTINEL_SCIM_BEARER_TOKEN"))!="" }
