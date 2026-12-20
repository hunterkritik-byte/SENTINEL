import React, { useEffect, useState } from "react";
import { ActivityIndicator, SafeAreaView, ScrollView, StyleSheet, Text, TextInput, Pressable, View } from "react-native";
import * as SecureStore from "expo-secure-store";
import { StatusBar } from "expo-status-bar";

const API_KEY = "sentinel.apiBase";
const TOKEN_KEY = "sentinel.devBearerToken";

type Project = { id: string; name: string; owner: string };

export default function App() {
  const [apiBase, setApiBase] = useState("http://127.0.0.1:8080");
  const [token, setToken] = useState("");
  const [projects, setProjects] = useState<Project[]>([]);
  const [message, setMessage] = useState("Connect to your SENTINEL API.");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    void (async () => {
      const savedBase = await SecureStore.getItemAsync(API_KEY);
      const savedToken = await SecureStore.getItemAsync(TOKEN_KEY);
      if (savedBase) setApiBase(savedBase);
      if (savedToken) setToken(savedToken);
    })();
  }, []);

  async function connect() {
    setBusy(true);
    setMessage("Connecting…");
    try {
      const base = apiBase.trim().replace(/\/+$/, "");
      await SecureStore.setItemAsync(API_KEY, base);
      await SecureStore.setItemAsync(TOKEN_KEY, token);
      const response = await fetch(base + "/api/v1/projects", {
        headers: { Authorization: "Bearer " + token, Accept: "application/json" },
      });
      if (!response.ok) throw new Error("API returned " + response.status);
      const data = (await response.json()) as Project[];
      setProjects(data);
      setMessage("Connected. " + data.length + " project(s) available.");
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Connection failed.");
    } finally {
      setBusy(false);
    }
  }

  async function disconnect() {
    await SecureStore.deleteItemAsync(TOKEN_KEY);
    setToken("");
    setProjects([]);
    setMessage("Local development token cleared.");
  }

  return (
    <SafeAreaView style={styles.safe}>
      <StatusBar style="light" />
      <ScrollView contentContainerStyle={styles.content}>
        <Text style={styles.eyebrow}>SENTINEL / MOBILE</Text>
        <Text style={styles.title}>Security, in context.</Text>
        <Text style={styles.sub}>Native iOS and Android client foundation</Text>
        <View style={styles.card}>
          <Text style={styles.label}>API base URL</Text>
          <TextInput autoCapitalize="none" autoCorrect={false} value={apiBase} onChangeText={setApiBase} style={styles.input} placeholder="https://sentinel.example.com" placeholderTextColor="#728096" />
          <Text style={styles.label}>Development bearer token</Text>
          <TextInput autoCapitalize="none" autoCorrect={false} secureTextEntry value={token} onChangeText={setToken} style={styles.input} placeholder="Paste a development token" placeholderTextColor="#728096" />
          <Pressable disabled={busy || !token.trim()} onPress={() => void connect()} style={styles.button}>
            {busy ? <ActivityIndicator color="#07111f" /> : <Text style={styles.buttonText}>Connect</Text>}
          </Pressable>
          <Text style={styles.message}>{message}</Text>
        </View>
        <Text style={styles.section}>Projects</Text>
        {projects.map((project) => (
          <View key={project.id} style={styles.project}>
            <Text style={styles.projectName}>{project.name}</Text>
            <Text style={styles.projectMeta}>{project.id} · {project.owner}</Text>
          </View>
        ))}
        {projects.length > 0 && <Pressable onPress={() => void disconnect()} style={styles.secondary}><Text style={styles.secondaryText}>Clear saved token</Text></Pressable>}
        <Text style={styles.notice}>This starter stores its development token using the device secure-storage facility. Native OIDC/SSO, MFA, push notifications and production app hardening are not yet connected. Do not use a production account token in this preview.</Text>
      </ScrollView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safe: { flex: 1, backgroundColor: "#07111f" },
  content: { padding: 24, gap: 16 },
  eyebrow: { color: "#61d7c4", fontSize: 12, letterSpacing: 2, fontWeight: "700", marginTop: 20 },
  title: { color: "#f4f7fb", fontSize: 32, fontWeight: "800" },
  sub: { color: "#9eacc0", fontSize: 14 },
  card: { backgroundColor: "#101d2e", borderColor: "#26364a", borderWidth: 1, borderRadius: 18, padding: 18, gap: 12, marginTop: 12 },
  label: { color: "#b7c4d5", fontSize: 12, fontWeight: "700" },
  input: { backgroundColor: "#07111f", color: "#f4f7fb", borderColor: "#31445d", borderWidth: 1, borderRadius: 10, padding: 13 },
  button: { backgroundColor: "#61d7c4", borderRadius: 10, padding: 14, alignItems: "center", marginTop: 4 },
  buttonText: { color: "#07111f", fontWeight: "800" },
  message: { color: "#9eacc0", fontSize: 13 },
  section: { color: "#f4f7fb", fontWeight: "700", fontSize: 18, marginTop: 10 },
  project: { padding: 16, backgroundColor: "#101d2e", borderRadius: 12, borderColor: "#26364a", borderWidth: 1, gap: 5 },
  projectName: { color: "#f4f7fb", fontSize: 15, fontWeight: "700" },
  projectMeta: { color: "#91a2b8", fontSize: 12 },
  secondary: { padding: 12, alignItems: "center" },
  secondaryText: { color: "#61d7c4", fontWeight: "700" },
  notice: { color: "#8191a7", fontSize: 12, lineHeight: 18, marginTop: 12 }
});
