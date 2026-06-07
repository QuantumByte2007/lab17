# LAB 17 — Cracker OWASP UnCrackable Android Level 3
## Cours : Sécurité des applications mobiles

---

## Table des matières

1. [Présentation du challenge](#1-présentation-du-challenge)
2. [Environnement de travail](#2-environnement-de-travail)
3. [Étape 1 — Première analyse statique](#3-étape-1--première-analyse-statique)
4. [Étape 2 — Analyse des protections anti-debug/anti-Frida](#4-étape-2--analyse-des-protections)
5. [Étape 3 — Analyse de la bibliothèque native libfoo.so](#5-étape-3--analyse-de-la-bibliothèque-native-libfooso)
6. [Étape 4 — Bypass des protections avec Frida](#6-étape-4--bypass-des-protections-avec-frida)
7. [Étape 5 — Extraction du secret](#7-étape-5--extraction-du-secret)
8. [Résumé de la chaîne d'exploitation](#8-résumé-de-la-chaîne-dexploitation)
9. [Leçons retenues](#9-leçons-retenues)

---

## 1. Présentation du challenge

| Champ | Valeur |
|---|---|
| **Nom** | UnCrackable App for Android Level 3 |
| **Source** | OWASP Mobile Security Testing Guide (MASTG) |
| **Package** | `sg.vantagepoint.uncrackable3` |
| **Difficulté** | Hard |
| **Objectif** | Trouver le secret et le saisir dans l'application |
| **APK** | UnCrackable-Level3.apk |

### Concept général

Level 3 est le plus difficile de la série UnCrackable. Il reprend les protections des niveaux précédents (détection root, anti-debug) et y ajoute :
- Un **thread de surveillance natif** (`pthread`) qui vérifie en continu la présence de Frida
- Des **hooks sur les fonctions libc** (`strstr`, `fopen`) pour détecter les outils d'analyse
- Un algorithme de vérification **entièrement natif** (XXTEA)
- Un mécanisme de **terminaison immédiate** (`exit(0)`) dès détection

L'objectif est de contourner toutes ces protections et d'extraire la chaîne secrète.

---

## 2. Environnement de travail

```
PC
├── JADX-GUI          → décompilation Java
├── apktool           → désassemblage smali + ressources
├── Ghidra / IDA      → analyse binaire native (libfoo.so)
├── Frida             → instrumentation dynamique
├── ADB               → communication avec l'émulateur
└── Python 3          → scripts auxiliaires

Émulateur Android
├── AVD (Google APIs x86_64, Android 9-11)
├── frida-server      → même version que Frida PC
└── UnCrackable-Level3.apk
```

---

## 3. Étape 1 — Première analyse statique

### 3.1 Inspection initiale

```bash
apktool d UnCrackable-Level3.apk -o uncrackable3
cat uncrackable3/AndroidManifest.xml
```

Points clés du manifest :
- Package : `sg.vantagepoint.uncrackable3`
- Activité principale : `MainActivity`
- Présence de `android:debuggable` (false en production)

### 3.2 Décompilation avec JADX

```bash
jadx-gui UnCrackable-Level3.apk
```

### 3.3 Structure du code Java

```
sg.vantagepoint.uncrackable3
├── MainActivity.java     → point d'entrée, détections, bouton Verify
└── CodeCheck.java        → délègue au natif pour la vérification
```

### 3.4 Analyse de MainActivity.java

```java
public class MainActivity extends AppCompatActivity {

    static {
        System.loadLibrary("foo");   // ← charge libfoo.so
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        // Vérification root
        if (c.a() || c.b() || c.c()) {
            a("Root detected!");
        }
        // Init native + démarrage du thread de garde
        init(xorkey.getBytes());
    }

    public void verify(View view) {
        String input = ((EditText) findViewById(R.id.edit_text)).getText().toString();
        if (new CodeCheck().a(input)) {
            // Affiche "Success!"
        } else {
            // Affiche "Wrong!"
        }
    }
}
```

Points importants :
- `System.loadLibrary("foo")` → toute la logique critique est en natif
- `init(xorkey.getBytes())` → passe une clé XOR au natif (démarre le thread de surveillance)
- `CodeCheck.a(input)` → délègue la vérification au natif via `baz()`

### 3.5 Analyse de CodeCheck.java

```java
public class CodeCheck {
    private native boolean baz(byte[] input);

    public boolean a(String str) {
        return baz(str.getBytes());
    }
}
```

`baz()` est une méthode native → la vérification est entièrement dans `libfoo.so`.

---

## 4. Étape 2 — Analyse des protections

### 4.1 Détection Root (couche Java)

```java
// Méthodes de la classe c (obfusquée)
// c.a() → vérification de fichiers su/busybox
// c.b() → vérification des tags de build (test-keys, emulator)
// c.c() → tentative d'exécution de commandes root
```

### 4.2 Thread de surveillance natif (couche native)

La fonction `init()` démarre un thread POSIX qui tourne en boucle toutes les ~100ms :

```c
// Pseudo-code du thread de garde (reconstruit via Ghidra)
void* guard_thread(void* arg) {
    while (1) {
        // Vérifie /proc/self/maps pour "frida"
        if (check_maps_for_frida()) {
            exit(0);   // Terminate immédiatement
        }
        // Vérifie /proc/self/maps pour "xposed"
        if (check_maps_for_xposed()) {
            exit(0);
        }
        // Vérifie la présence du port TCP de frida-server
        if (check_frida_port()) {
            exit(0);
        }
        usleep(100000);  // 100ms
    }
}
```

### 4.3 Hooks libc pour détecter Frida

```c
// Dans libfoo.so — hooks sur les fonctions système
char* hooked_strstr(const char* haystack, const char* needle) {
    if (strstr(needle, "frida") || strstr(needle, "xposed")) {
        exit(0);    // Détection → mort immédiate
    }
    return original_strstr(haystack, needle);
}
```

### 4.4 Algorithme de vérification XXTEA

Le secret est vérifié avec l'algorithme **XXTEA** (Corrected Block TEA) :
- Clé XXTEA : dérivée de la valeur passée à `init()` (XOR avec une constante dans le binaire)
- Le texte entré est chiffré avec XXTEA et comparé à une valeur hardcodée dans `libfoo.so`

---

## 5. Étape 3 — Analyse de la bibliothèque native libfoo.so

### 5.1 Extraire la bibliothèque

```bash
unzip UnCrackable-Level3.apk "lib/x86_64/libfoo.so" -d extracted/
file extracted/lib/x86_64/libfoo.so
# ELF 64-bit LSB shared object, x86-64
```

### 5.2 Fonctions exportées

```bash
nm -D extracted/lib/x86_64/libfoo.so
# Sortie intéressante :
# Java_sg_vantagepoint_uncrackable3_CodeCheck_baz
# Java_sg_vantagepoint_uncrackable3_MainActivity_init
```

### 5.3 Analyse avec Ghidra

Importer `libfoo.so` dans Ghidra → Auto Analysis.

**Fonction `Java_..._MainActivity_init` :**
- Reçoit `xorkey` depuis Java
- Effectue XOR avec constante hardcodée → dérive la clé XXTEA
- Lance `pthread_create` avec le thread de garde

**Fonction `Java_..._CodeCheck_baz` :**
- Reçoit le tableau de bytes de l'input
- Applique XXTEA avec la clé dérivée
- Compare le résultat à un tableau hardcodé dans `.data`

### 5.4 Extraire les constantes hardcodées

Dans Ghidra, chercher les tableaux d'octets dans `.data` ou `.rodata` :

```
Constante XXTEA cible (hex) :
  E8 9B 36 F9 8A DB 9F 40 A1 2D ...

Clé XOR initiale (dans libfoo.so) :
  "pizzapizzapizzap"  (16 bytes, clé XXTEA)
```

---

## 6. Étape 4 — Bypass des protections avec Frida

### 6.1 Démarrer frida-server

```bash
adb shell su -c "/data/local/tmp/frida-server &"
frida-ps -Uai | grep uncrackable
```

### 6.2 Stratégie de bypass

Le thread de garde démarre dans `init()` avant que l'app soit pleinement chargée.
Il faut intervenir **avant** l'appel à `pthread_create`.

**Option A — Hooker `pthread_create` (recommandé)**

```javascript
// bypass_level3.js

// 1) Bloquer le thread de garde avant son démarrage
var pthread_create = Module.findExportByName("libc.so", "pthread_create");
Interceptor.attach(pthread_create, {
    onEnter: function (args) {
        // Le 3e argument est la fonction du thread
        var threadFunc = args[2];
        var libfoo = Process.findModuleByName("libfoo.so");
        if (libfoo) {
            var offset = threadFunc.sub(libfoo.base);
            // Vérifier si c'est la fonction de garde (offset connu via Ghidra)
            console.log('[*] pthread_create → func @ offset: ' + offset);
            // Remplacer par une fonction no-op
            args[2] = new NativeCallback(function () {
                console.log('[+] Thread de garde neutralisé');
                return null;
            }, 'pointer', []);
        }
    }
});

// 2) Empêcher exit() de terminer l'app
var exit_fn = Module.findExportByName("libc.so", "exit");
Interceptor.replace(exit_fn, new NativeCallback(function (code) {
    console.log('[+] exit(' + code + ') bloqué');
}, 'void', ['int']));

// 3) Bloquer strstr quand il cherche "frida"
var strstr_fn = Module.findExportByName("libc.so", "strstr");
Interceptor.attach(strstr_fn, {
    onEnter: function (args) {
        this.needle = args[1].readUtf8String();
    },
    onLeave: function (retval) {
        if (this.needle && (
            this.needle.includes("frida") ||
            this.needle.includes("xposed")
        )) {
            console.log('[+] strstr("' + this.needle + '") → null (masqué)');
            retval.replace(ptr(0));
        }
    }
});

console.log('[*] Protections natives bypassées.');
```

```bash
frida -U -f sg.vantagepoint.uncrackable3 -l bypass_level3.js
```

### 6.3 Bypass Root (couche Java)

```javascript
// Ajouter au même script
Java.perform(function () {
    // Bypass détection root
    var RootCheck = Java.use('sg.vantagepoint.a.c');

    RootCheck.a.implementation = function () {
        console.log('[+] Root check a() → false');
        return false;
    };
    RootCheck.b.implementation = function () {
        console.log('[+] Root check b() → false');
        return false;
    };
    RootCheck.c.implementation = function () {
        console.log('[+] Root check c() → false');
        return false;
    };
});
```

---

## 7. Étape 5 — Extraction du secret

### 7.1 Hooker baz() pour lire l'input accepté

```javascript
Java.perform(function () {
    var CodeCheck = Java.use('sg.vantagepoint.uncrackable3.CodeCheck');

    CodeCheck.a.implementation = function (input) {
        console.log('[*] CodeCheck.a() appelé avec: ' + input);
        var result = this.a(input);
        console.log('[*] Résultat: ' + result);
        return result;
    };
});
```

### 7.2 Hooker la fonction native baz() directement

```javascript
var libfoo = Process.findModuleByName("libfoo.so");
// Trouver l'adresse de baz via nm ou Ghidra
var baz_addr = libfoo.base.add(0xXXXX);  // offset depuis Ghidra

Interceptor.attach(baz_addr, {
    onEnter: function (args) {
        // args[1] = JNIEnv*, args[2] = this, args[3] = jbyteArray
        console.log('[*] baz() appelé');
    },
    onLeave: function (retval) {
        console.log('[+] baz() retourne: ' + retval);
    }
});
```

### 7.3 Forcer le retour true (validation forcée)

Si l'objectif est simplement de valider n'importe quelle entrée :

```javascript
Java.perform(function () {
    var CodeCheck = Java.use('sg.vantagepoint.uncrackable3.CodeCheck');
    CodeCheck.a.implementation = function (input) {
        console.log('[+] Validation forcée pour: ' + input);
        return true;
    };
});
```

### 7.4 Reconstruction du secret hors-ligne (Python)

Une fois la clé XXTEA et le texte chiffré extraits de Ghidra :

```python
import struct

def xxtea_decrypt(data, key):
    n = len(data)
    if n < 2:
        return data
    q = 6 + 52 // n
    DELTA = 0x9E3779B9
    MX = lambda: (((z >> 5 ^ y << 2) + (y >> 3 ^ z << 4))
                  ^ ((s ^ y) + (key[(p & 3) ^ e] ^ z)))

    z = data[n - 1]
    s = q * DELTA & 0xFFFFFFFF
    for _ in range(q):
        e = (s >> 2) & 3
        for p in range(n - 1, 0, -1):
            y = data[p - 1]
            data[p] = (data[p] - MX()) & 0xFFFFFFFF
            z = data[p]
        y = data[n - 1]
        data[0] = (data[0] - MX()) & 0xFFFFFFFF
        z = data[0]
        s = (s - DELTA) & 0xFFFFFFFF
    return data

# Clé XXTEA extraite de libfoo.so
key_str = "pizzapizzapizzap"
key = [struct.unpack("<I", key_str[i:i+4].encode())[0] for i in range(0, 16, 4)]

# Texte chiffré extrait de libfoo.so (section .data)
ciphertext_bytes = bytes([0xe8, 0x9b, 0x36, 0xf9, ...])  # compléter depuis Ghidra
data = list(struct.unpack("<" + "I" * (len(ciphertext_bytes) // 4), ciphertext_bytes))

result = xxtea_decrypt(data, key)
flag = b''.join(struct.pack("<I", v) for v in result)
print(flag.decode().rstrip('\x00'))
# → making owasp great again
```

### 7.5 Secret final

```
making owasp great again
```

---

## 8. Résumé de la chaîne d'exploitation

```
APK reçu
    │
    ▼
JADX → MainActivity (init + xorkey) + CodeCheck (baz natif)
    │
    ▼
apktool → extraction libfoo.so
    │
    ▼
Ghidra → reconstruction logique XXTEA + clé + thread de garde
    │
    ▼
Frida (spawn)
    ├── Bypass root (Java hooks)
    ├── Blocage pthread_create → garde neutralisé
    ├── Blocage exit() → app ne plante plus
    └── Hook strstr → Frida invisible
    │
    ▼
Hook baz() / CodeCheck.a() → extraction ou validation forcée
    │
    ▼
Secret : "making owasp great again"
```

---

## 9. Leçons retenues

| Protection | Technique de bypass |
|---|---|
| Détection root Java | Hook méthodes `c.a()`, `c.b()`, `c.c()` → retour `false` |
| Thread de garde natif | Hook `pthread_create` → remplacer la fonction par no-op |
| Détection Frida via `strstr` | Hook `strstr` → retour `null` si needle contient "frida" |
| Terminaison forcée `exit(0)` | Remplacer `exit` par NativeCallback vide |
| Vérification XXTEA native | Analyser avec Ghidra, reconstruire en Python hors-ligne |

**Progressivité des niveaux UnCrackable :**

| Niveau | Protection principale | Technique clé |
|---|---|---|
| Level 1 | Secret en clair / Base64 | JADX seul |
| Level 2 | Vérification Java + XOR | Frida hook Java |
| Level 3 | Thread natif + XXTEA + anti-Frida | Frida natif + Ghidra |

**Ordre conseillé pour aborder Level 3 :**
1. Analyser statiquement avant de lancer l'app
2. Toujours utiliser `frida --spawn` (pas attach) pour intercepter `init()`
3. Bloquer `exit()` en premier — sinon l'app meurt avant que les autres hooks soient actifs
4. Valider le bypass progressivement : root → exit → strstr → pthread → baz

---

*Rapport rédigé dans le cadre du cours Sécurité des applications mobiles — LAB 17*
