import React, { useEffect, useRef, useState } from "react";
import { ActivityIndicator, SafeAreaView, ScrollView, StyleSheet, Text, TextInput, Pressable, View } from "react-native";
import * as SecureStore from "expo-secure-store";
import * as AuthSession from "expo-auth-session";
import * as WebBrowser from "expo-web-browser";
import { StatusBar } from "expo-status-bar";

WebBrowser.maybeCompleteAuthSession();
const API_KEY="sentinel.apiBase",ISSUER_KEY="sentinel.issuer",CLIENT_KEY="sentinel.clientId",TOKEN_KEY="sentinel.oidcSession";
type Project={id:string;name:string;owner:string};
type Challenge={state:string;nonce:string;issuer:string;client_id:string};

export default function App(){
  const [apiBase,setApiBase]=useState("https://sentinel.example.com");
  const [issuer,setIssuer]=useState("https://identity.example.com");
  const [clientId,setClientId]=useState("");
  const [session,setSession]=useState("");
  const [projects,setProjects]=useState<Project[]>([]);
  const [challenge,setChallenge]=useState<Challenge|null>(null);
  const [message,setMessage]=useState("Configure your SENTINEL API and OIDC public client.");
  const [busy,setBusy]=useState(false);
  const handled=useRef<string>("");
  const redirectUri=AuthSession.makeRedirectUri({scheme:"sentinel",path:"oauthredirect"});
  const discovery=AuthSession.useAutoDiscovery(issuer.trim());
  // Expo's hook requires a concrete config. The placeholder values are never
  // used to start authorization; the UI enables promptAsync only after the
  // server has supplied a state/nonce challenge.
  const [request,response,promptAsync]=AuthSession.useAuthRequest({
    clientId:clientId.trim()||"pending",
    redirectUri,
    responseType:AuthSession.ResponseType.Code,
    usePKCE:true,
    scopes:["openid","profile","email"],
    state:challenge?.state??"pending",
    extraParams:{nonce:challenge?.nonce??"pending"}
  },discovery);

  useEffect(()=>{void(async()=>{
    const [base,savedIssuer,savedClient,savedToken]=await Promise.all([
      SecureStore.getItemAsync(API_KEY),SecureStore.getItemAsync(ISSUER_KEY),
      SecureStore.getItemAsync(CLIENT_KEY),SecureStore.getItemAsync(TOKEN_KEY)
    ]);
    if(base)setApiBase(base);if(savedIssuer)setIssuer(savedIssuer);if(savedClient)setClientId(savedClient);
    if(savedToken){setSession(savedToken);await loadProjects(base||apiBase,savedToken);}
  })();},[]);

  async function loadProjects(base:string,token:string){
    try{const response=await fetch(base.replace(/\/+$/,"")+"/api/v1/projects",{headers:{Authorization:"Bearer "+token,Accept:"application/json"}});
      if(!response.ok)throw new Error("Project API returned "+response.status);
      setProjects(await response.json() as Project[]);setMessage("Signed in. Organization and project permissions are enforced by SENTINEL.");
    }catch(error){setMessage(error instanceof Error?error.message:"Unable to load projects.");}
  }

  async function prepareLogin(){
    setBusy(true);setMessage("Preparing secure sign-in…");
    try{
      const base=apiBase.trim().replace(/\/+$/,"");
      if(!/^https:\/\//i.test(base)||!/^https:\/\//i.test(issuer.trim())||!clientId.trim())throw new Error("Use HTTPS API/issuer URLs and enter the OIDC public client ID.");
      await Promise.all([SecureStore.setItemAsync(API_KEY,base),SecureStore.setItemAsync(ISSUER_KEY,issuer.trim()),SecureStore.setItemAsync(CLIENT_KEY,clientId.trim())]);
      const res=await fetch(base+"/auth/oidc/mobile/challenge",{headers:{Accept:"application/json"}});
      if(!res.ok)throw new Error("Could not prepare OIDC challenge ("+res.status+").");
      const data=await res.json() as Challenge;
      if(data.issuer!==issuer.trim()||data.client_id!==clientId.trim())throw new Error("Mobile OIDC issuer/client ID does not match the API configuration.");
      setChallenge(data);setMessage("Challenge ready. Continue to your identity provider.");
    }catch(error){setMessage(error instanceof Error?error.message:"Sign-in preparation failed.");}
    finally{setBusy(false);}
  }

  async function finishLogin(code:string,state:string){
    if(!request?.codeVerifier||!challenge||state!==challenge.state||!discovery)throw new Error("OIDC state or PKCE verifier is unavailable.");
    const token=await AuthSession.exchangeCodeAsync({
      clientId:clientId.trim(),code,redirectUri,
      extraParams:{code_verifier:request.codeVerifier}
    },discovery);
    if(!token.idToken)throw new Error("Identity provider did not return an ID token.");
    const base=apiBase.trim().replace(/\/+$/,"");
    const res=await fetch(base+"/auth/oidc/mobile/session",{method:"POST",headers:{"Content-Type":"application/json",Accept:"application/json"},body:JSON.stringify({state,id_token:token.idToken})});
    const data=await res.json() as {session_token?:string;error?:string};
    if(!res.ok||!data.session_token)throw new Error(data.error||"SENTINEL rejected the mobile identity session.");
    await SecureStore.setItemAsync(TOKEN_KEY,data.session_token);
    setSession(data.session_token);setChallenge(null);await loadProjects(base,data.session_token);
  }

  useEffect(()=>{if(response?.type!=="success"||!response.params.code||!response.params.state||handled.current===response.params.state)return;
    handled.current=response.params.state;setBusy(true);setMessage("Verifying identity and MFA…");
    void finishLogin(response.params.code,response.params.state).catch(error=>setMessage(error instanceof Error?error.message:"Sign-in failed.")).finally(()=>setBusy(false));
  },[response,request,challenge,discovery]);

  async function logout(){
    setBusy(true);try{if(session)await fetch(apiBase.replace(/\/+$/,"")+"/auth/logout",{method:"POST",headers:{Authorization:"Bearer "+session}});
      await SecureStore.deleteItemAsync(TOKEN_KEY);setSession("");setProjects([]);setChallenge(null);setMessage("Signed out and local session token cleared.");
    }finally{setBusy(false);}
  }

  return <SafeAreaView style={styles.safe}><StatusBar style="light"/><ScrollView contentContainerStyle={styles.content}>
    <Text style={styles.eyebrow}>SENTINEL / NATIVE</Text><Text style={styles.title}>Security, in context.</Text>
    <Text style={styles.sub}>iOS and Android · OIDC Authorization Code + PKCE</Text>
    <View style={styles.card}>
      <Text style={styles.label}>SENTINEL API URL</Text><TextInput autoCapitalize="none" autoCorrect={false} value={apiBase} onChangeText={setApiBase} style={styles.input}/>
      <Text style={styles.label}>OIDC issuer</Text><TextInput autoCapitalize="none" autoCorrect={false} value={issuer} onChangeText={setIssuer} style={styles.input}/>
      <Text style={styles.label}>Native OIDC public client ID</Text><TextInput autoCapitalize="none" autoCorrect={false} value={clientId} onChangeText={setClientId} style={styles.input}/>
      {!session?<><Pressable disabled={busy||!clientId.trim()} onPress={()=>void prepareLogin()} style={styles.button}>{busy?<ActivityIndicator color="#07111f"/>:<Text style={styles.buttonText}>Prepare secure sign-in</Text>}</Pressable>
        {challenge&&<Pressable disabled={busy||!request||!discovery} onPress={()=>void promptAsync()} style={styles.button}><Text style={styles.buttonText}>Continue with SSO</Text></Pressable>}</>
      :<Pressable disabled={busy} onPress={()=>void logout()} style={styles.button}><Text style={styles.buttonText}>Sign out</Text></Pressable>}
      <Text style={styles.message}>{message}</Text>
    </View>
    <Text style={styles.section}>Projects</Text>
    {projects.map(p=><View key={p.id} style={styles.project}><Text style={styles.projectName}>{p.name}</Text><Text style={styles.projectMeta}>{p.id} · {p.owner}</Text></View>)}
    <Text style={styles.notice}>The native app stores only the opaque SENTINEL session token in device secure storage. MFA assurance and organization/project permissions are checked by the API. Configure a native public OIDC client with the sentinel://oauthredirect callback. No client secret belongs in the app.</Text>
  </ScrollView></SafeAreaView>;
}
const styles=StyleSheet.create({
 safe:{flex:1,backgroundColor:"#07111f"},content:{padding:24,gap:16},
 eyebrow:{color:"#61d7c4",fontSize:12,letterSpacing:2,fontWeight:"700",marginTop:20},
 title:{color:"#f4f7fb",fontSize:32,fontWeight:"800"},sub:{color:"#9eacc0",fontSize:14},
 card:{backgroundColor:"#101d2e",borderColor:"#26364a",borderWidth:1,borderRadius:18,padding:18,gap:12,marginTop:12},
 label:{color:"#b7c4d5",fontSize:12,fontWeight:"700"},input:{backgroundColor:"#07111f",color:"#f4f7fb",borderColor:"#31445d",borderWidth:1,borderRadius:10,padding:13},
 button:{backgroundColor:"#61d7c4",borderRadius:10,padding:14,alignItems:"center",marginTop:4},buttonText:{color:"#07111f",fontWeight:"800"},
 message:{color:"#9eacc0",fontSize:13},section:{color:"#f4f7fb",fontWeight:"700",fontSize:18,marginTop:10},
 project:{padding:16,backgroundColor:"#101d2e",borderRadius:12,borderColor:"#26364a",borderWidth:1,gap:5},
 projectName:{color:"#f4f7fb",fontSize:15,fontWeight:"700"},projectMeta:{color:"#91a2b8",fontSize:12},
 notice:{color:"#8191a7",fontSize:12,lineHeight:18,marginTop:12}
});
