# Create your own hashcat plugin

Pelle & Ewald

## Contents

- Welcome to the workshop
- 1. hashcat knowledge boost
  - 1.1 Programming in hashcat
  - 1.3 Inside and outside kernels
  - 1.4 Three attack modes
  - 1.5 GPU and CPU
  - 1.6 Sharing a plugin
- 2. To do before the workshop
  - Step 1: Unpack
  - Step 2: Install and compile hashcat
  - Step 3: a quick test
  - Step 4: Create your own reference implementation
  - Java reference implementation
- 3. The module
  - Step 1: Give your plugin a unique attack number
  - Step 2: Configure the module
  - Step 3: Define the struct
  - Step 4: Define the temporary struct
  - Step 5: Add the hash_decode() method
  - Step 6: Add the hash_encode() method
  - Step 7: Add the init () method
  - Step 8: Gone through all of the steps? Let's compile
- 4. The kernel
  - Step 9: Rename the template
  - Step 10: Split your implementation
  - Step 11: Copy the structs
  - Step 12: Insert your attack number in the kernel
  - Step 13: Enter the init() method
  - Step 14: Adjust the loop() method
  - Step 15: Fill the comp()
  - Ready? Let's attack!
  - Tip: Use print lines
- Conclusion!
- Vital hashcat terminology

## Welcome to the workshop

This workshop will teach you how to add a simple plugin to hashcat. At the end of the day, you will have a working plugin and know what steps to follow to add it to hashcat.

Along the way, you will gain a practical understanding of how hashcat works.

> **Tip**
>
> We will not explain in detail how hashcat works during the workshop. To learn more or resolve a problem, see the hashcat Plugin Development Guide in the docs folder of the hashcat repository.

For this workshop, you need a basic knowledge of security and cryptography. You also need to know how to use hashcat from the command line and provide the correct parameters for the attack you want to run.

## 1. hashcat knowledge boost

Hashcat is a powerful open-source password-cracking tool that uses the GPU and sometimes the CPU. In very simple attacks, hashcat can test billions of password hashes per second.

During an attack, hashcat generates and processes password candidates and compares each result against the hash you are trying to crack. If the result matches, the attack succeeds and the password has been found.

> **Tip**
>
> This first chapter provides useful background for the workshop. It introduces important terminology and explains how to approach plugin development. If you already know this material, you can go straight to chapter 2.

**Example of a successful MD5 attack**

```text
8743b52063cd84097a65d1633f5c74f5:hashcat

Session..........: hashcat
Status...........: Cracked
Hash.Mode........: 0 (MD5)
Hash.Target......: 8743b52063cd84097a65d1633f5c74f5
Time.Started.....: Tue Jul 11 09:28:21 2023 (0 secs)
Time.Estimated...: Tue Jul 11 09:28:21 2023 (0 secs)
Kernel.Feature...: Pure Kernel
Guess.Mask.......: hashca?l [7]
Guess.Queue......: 1/1 (100.00%)
Speed.#1.........:    79172 H/s (0.03ms) @ Accel:2048 Loops:1 Thr:32 Vec:1
Speed.#*.........:    79172 H/s
Recovered........: 1/1 (100.00%) Digests (total), 1/1 (100.00%) Digests (new)
Progress.........: 26/26 (100.00%)
Rejected.........: 0/26 (0.00%)
Restore.Sub.#1...: Salt:0 Amplifier:0-1 Iteration:0-1
Candidate.Engine.: Device Generator
Candidates.#1....: hashcan -> hashcaq
Hardware.Mon.#1..: Temp: 29c Fan: 30% Util: 0% Core:1725MHz Mem:7000MHz Bus:16
```

Want to know more about how to use hashcat? Check out the wiki at https://hashcat.net/wiki/, where you can find frequently asked questions and more.


## 1.1 Programming in hashcat

The hashcat framework is written in C, and its cryptographic algorithms are written in OpenCL for the GPU.

You need two components to add a plugin to hashcat: a module and a kernel:

- The module contains the attack's configuration, written in C. This lets your plugin use hashcat's features and structure.
- The kernel contains the cryptographic operations that turn a password candidate into a result. It is written in OpenCL so it can run on the GPU.

> **Tip**
>
> Very convenient! You do not have to know how to control the GPU and copy data. Hashcat will handle all of it for you. All you have to do is focus on the cryptographic part.

```text
        +-------------------------------------------------+
        |                  Framework (c)                  |
        +-------------------------------------------------+
               ^   |
               |   v
        +---------------+  +----+ +----+ +----+ +----+ +----+
        |    Module     |  |    | |    | |    | |    | |    |
        |               |  |    | |    | |    | |    | |    |   Plugins
        |    Kernel     |  |    | |    | |    | |    | |    |
        +---------------+  +----+ +----+ +----+ +----+ +----+
               ^   |
               |   v
        +-------------------------------------------------+
        |            Crypto tool box (OpenCL)             |
        +-------------------------------------------------+
```

*Relationship between the different parts of hashcat*

## 1.3 Inside and outside kernels

Hashcat supports two kernel types: inside and outside. The kernel file name identifies the hash-mode, the attack type and the kernel type.

| | |
| --- | --- |
| `m<number>-pure.cl` | A file name containing the hash-mode number without an attack-mode suffix identifies an 'outside' kernel. |
| `m<number>_a3-pure.cl`<br>`m<number>_a3-optimized.cl` | A file name containing a0, a1 or a3 identifies an 'inside' kernel for a specific attack mode. |

### Inside kernel

The 'inside' kernel is intended for fast algorithms where generating passwords may take longer than executing the cryptographic operations.

### Outside kernel

The 'outside' kernel is used for slow attacks where the cryptographic operations take most of the time, for example when hashcat must execute many iterations or use a large amount of memory. An outside kernel needs only one kernel file.

## 1.4 Three attack modes

Hashcat has different attack modes that you can use. These modes are wordlist, combinator and brute-force. You need to understand these three modes to create your own plugin:

1. **Wordlist [-a 0]**

   Hashcat tries every word in a list. For example, the list may be compiled from contextual information about a case. This type of attack is also called a dictionary attack.

2. **Combinator [-a 1]**

   Hashcat combines two wordlists.

3. **Brute-force [-a 3]**

   Instead of trying existing words, you can generate new combinations. For example, you can use this mask: `hello?d?d?d?d?d`. Hashcat then tries every combination from `hello00000` to `hello99999`.

> **Tip**
>
> Not every attack has the same performance. For instance, if an attack cracks 10 passwords per second, it makes more sense to compile a dictionary of likely password candidates than to use the brute-force option.

The OpenCL folder contains the kernels for all hash-modes. The file name shows which attack type the hash-mode covers:

| | |
| --- | --- |
| `m00050_a0-pure.cl`<br>`m00050_a0-optimized.cl` | 50 stands for the hash mode 'HMAC-MD5 (key = $pass)'.<br>a0 shows that it is a wordlist attack. Enter `-a 0` in the command prompt if you want to start a wordlist attack. This is therefore an inside kernel. |
| `m00050_a1-pure.cl`<br>`m00050_a1-optimized.cl` | 50 stands for the hash mode 'HMAC-MD5 (key = $pass)'.<br>a1 shows that this is a combinator attack. |
| `m00050_a3-pure.cl`<br>`m00050_a3-optimized.cl` | 50 stands for the hash mode 'HMAC-MD5 (key = $pass)'.<br>a3 shows that this is a brute-force attack. |
| `m00400-pure.cl` | 400 stands for the hash mode 'phpass'<br>This hash mode is suitable for all attack types. You can tell because there is no a0, a1 or a3 in the file name. This is therefore an outside kernel. |

### Difference between pure and optimized

Some kernel files are pure while others are optimized, but what is the difference?

- The 'pure' kernel can process password lengths of up to 256 characters. Hashcat expects your plugin to handle this maximum. If it supports fewer characters, such as 40, state this explicitly in your module.
- The 'optimized' kernel favors performance and can usually process fewer characters. The maximum password length is printed on the console when you start the attack. Generally, the maximum password length is 32 characters for optimized kernels. If you want to try only short passwords, use an optimized kernel because its performance is usually better.

## 1.5 GPU and CPU

Hashcat is optimized to use the GPU for attack computations. A GPU can handle many complex computations at the same time. However, a powerful CPU is also important. GPU-resistant algorithms such as scrypt and Argon2 are increasingly common. These algorithms require more memory and fewer conventional computations.

For each attack, consider which cryptographic operations it requires and which hardware or combination of hardware is most suitable.

> **Tip**
>
> Before working on a new attack, check whether hashcat already contains something similar that you can use as a starting point. If there is no similar attack, start with an outside kernel. If the algorithm is very fast, you can later convert it to an inside kernel.
>
> Do not worry. We will explain this further during the workshop.

## 1.6 Sharing a plugin

This workshop teaches you how to develop a new plugin. A plugin contains only the code needed for your attack, so you do not have to change the hashcat source. To share it, you need only the module and kernel file. If a new hashcat release breaks the plugin, you need to update only those plugin files.

## 2. To do before the workshop

Complete the setup on your computer before the workshop. This chapter explains what to do and why it is necessary.

You need a laptop with Linux or macOS for the workshop. If you are using a Windows laptop, you need to install WSL (Windows Subsystem for Linux). You also need an IDE or text editor you feel comfortable working with.

> **Tip**
>
> We recommend using version control. Git is a good option. You do not need it for the workshop, but it will come in handy once you start working on your own plugins. You can use Git to try changes and revert to a stable point if necessary.

You must install hashcat on your laptop for the workshop. The necessary steps are below.

### Step 1: Unpack

This workshop contains the following files:

- This manual
- A sample hash: `example.hash`
- Ready-made module and kernel: `module_12345.c` and `m12345-pure.cl`. Use them as references if you run into trouble. By the end of the workshop, you will have created your own files.
- Blank module and kernel: `module_template.c` and `m-template-pure.cl`. You will fill these templates during the workshop.

### Step 2: Install and compile hashcat

1. Clone hashcat and build it. The files that ship with this workshop track master, not a release, so a released tarball may not build them:

```bash
git clone https://github.com/hashcat/hashcat.git
cd hashcat
```

2. In the console, from the `hashcat` folder, run:

```bash
make clean; make
```

### Step 3: a quick test

Want to know for sure that the compilation process was successful? Do this quick test.

- Try to crack this hash: `fc3c55df519b1fe37d132bccfc788d15`
- Use this command:

```bash
./hashcat -a 3 -m 0 <hash> ?l?l?ldiebol
```

What does each argument do?

- The `-a` stands for attack mode and 3 stands for brute-force
- The `-m` stands for hash-type and 0 for MD5
- The hash you want to crack is in `<hash>`
- The `?` stands for charset and the `l` for lowercase
- The letters 'diebol' mean that the password ends with these characters

You are therefore searching for a password that consists of 9 lowercase letters: studiebol

> **Tip**
>
> This command uses an algorithm included in hashcat by default. Are you curious about the other options? Use `--help`.

### Step 4: Create your own reference implementation

It is easier to create a reference implementation before working directly in hashcat. First determine what the hash looks like without having to consider hashcat's configuration. A reference implementation also helps you understand every step of the algorithm and define all the properties of your attack beforehand.

> **Tip**
>
> A few tips:
>
> - Create the reference implementation in a language you have mastered, such as Java or Python.
> - Make sure you understand every step.
> - Add print statements at every step so you can check the output.

Follow this step and understand it thoroughly. It provides the details needed to create a plugin. In cryptography, the smallest mistake can prevent a hash from cracking. You also need this knowledge to implement optimizations.

> **Tip**
>
> Good to know: the workshop uses a fictional cryptographic implementation that hashes the password with MD5 and then decrypts the data with AES-128.

In this implementation, MD5 is used as a key derivation function (KDF). It turns a password into the key for the next step, where AES-128 decrypts some data. AES usually needs an initialization vector (IV). To keep the example simple, the IV consists entirely of zeros.

#### Create your own reference implementation for the workshop

If you have enough time, create your own reference implementation of the steps below. The encrypted data to decrypt is also shown below.

**Input for your reference implementation**

|  |  |
| --- | --- |
| Salt | dc1153d3069912c5ce8c4fc75797c5b4 |
| Iterations | 10000 |
| Encrypted data | 49493e63559ba3669b1b14ad958aaed1086433a1bcd2d1ac9df28ced1d14f810 |

**Sample input hash**

```text
dc1153d3069912c5ce8c4fc75797c5b4:10000:49493e63559ba3669b1b14ad958aaed1086433a1bcd2d1ac9df28ced1d14f810
```

You need to carry out a few steps to decrypt the encrypted data.

1. Run the password 'hashcat' and salt in the table through MD5.

**Output**

```text
Password
    Hex                                              | Text
   --------------------------------------------------+------------------
    68 61 73 68 63 61 74                             | hashcat

Salt
    Hex                                              | Text
   --------------------------------------------------+------------------
    DC 11 53 D3 06 99 12 C5 CE 8C 4F C7 57 97 C5 B4 | ..S.......O.W...

Result of MD5 round 1:
    Hex                                              | Text
   --------------------------------------------------+------------------
    CF BD BF 9C B5 49 74 C4 7F FB CF 9E ED 5B EA 74 | .....It......[.t
```

2. Replace the first 4 bytes with 0, 1, 2, 3

**Output**

```text
MD5 hash first 4 bytes replaced with 0x00, 0x01, 0x02, 0x03:
    Hex                                              | Text
   --------------------------------------------------+------------------
    00 01 02 03 B5 49 74 C4 7F FB CF 9E ED 5B EA 74 | .....It......[.t
```

3. Now run this hash 10.000 times through MD5

**Output after 10,000 MD5 iterations**

```text
MD5 Digest after 10.000 iterations:
    Hex                                              | Text
   --------------------------------------------------+------------------
    9F 64 87 2F 52 74 B0 E1 A7 AA 59 CE 05 01 2D 0B | .d./Rt....Y...-.
```

4. Use this hash as a key for AES-128 decryption. For this implementation, we use 16 zero bytes as the IV.

**Decryption output**

```text
Encrypted Text:
    Hex                                              | Text
   --------------------------------------------------+------------------
    49 49 3E 63 55 9B A3 66 9B 1B 14 AD 95 8A AE D1 | II>cU..f........
    08 64 33 A1 BC D2 D1 AC 9D F2 8C ED 1D 14 F8 10 | .d3.............

Decrypted Text:
    Hex                                              | Text
   --------------------------------------------------+------------------
    00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 | ................
    00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 | ................
```

5. Check the decrypted data. See all zeros? Congratulations, you have found the password.

If your output is incorrect, check the intermediate steps once again to determine where the problem lies.

### Java reference implementation

This example may help you create your own reference implementation.

**Java reference example for the workshop**

```java
public class WorkshopReference {
    private static final byte[] IV = new byte[16]; // filled with 16 zero bytes
    private static final byte[] TARGET = new byte[32]; // filled with 32 zero bytes

    public static void main(final String[] args) throws Exception {
        // Password that is being used
        final byte[] passwordBytes = "hashcat".getBytes();
        // Salt of 16 bytes
        final byte[] salt = Utils.hexToBytes("dc1153d3069912c5ce8c4fc75797c5b4");
        // Number of rounds to perform the MD5
        final int rounds = 10000;
        // Encrypted data that we want to decrypt
        final byte[] encrypted =
Utils.hexToBytes("49493e63559ba3669b1b14ad958aaed1086433a1bcd2d1ac9df28ced1d14f810");

        // Calculate the MD5 of the password and salt
        final MessageDigest md5 = MessageDigest.getInstance("MD5");
        md5.update(passwordBytes, 0, passwordBytes.length);
        md5.update(salt, 0, salt.length);

        final byte[] initialDigest = md5.digest();

        // Replace the first 4 bytes with 0x00010203
        initialDigest[0] = 0;
        initialDigest[1] = 1;
        initialDigest[2] = 2;
        initialDigest[3] = 3;

        // Perform MD5 for the number of rounds specified
        byte[] digest = initialDigest;
        for (int i = 0; i < rounds; i++) {
            md5.update(digest, 0, digest.length);
            digest = md5.digest();
        }

        // Use the generated MD5 hash as a AES-key to decrypt the encrypted data
        // The IV is 16 zero bytes
        final byte[] aeskey = digest;

        final Cipher wrappingCipher = Cipher.getInstance("AES/CBC/NoPadding");
        final SecretKeySpec keySpec = new SecretKeySpec(aeskey, "AES");
        wrappingCipher.init(DECRYPT_MODE, keySpec, new IvParameterSpec(IV));

        final byte[] decryptedText = wrappingCipher.doFinal(encrypted);

        // Verify that the decrypted data only contains zeroes for success
        if (Arrays.equals(TARGET, decryptedText)) {
            System.out.println("SUCCESS!");
        }
        else {
            System.out.println("FAILED!");
        }
    }

}
```

## 3. The module

Did your reference implementation work, and do you understand all the necessary steps? Then you are ready to start the workshop. This chapter guides you through the remaining work. The provided templates help you avoid getting stuck and finish with a working plugin.

You need to create a module and a kernel for a plugin. The workshop contains two templates that you can use to turn your reference implementation into a hashcat plugin. These templates contain the minimum elements a plugin needs.

|   |   |
|---|---|
| **The module**<br>`module_template.c` | The module is written in C. In the module, you will specify how the input is processed before being sent to the GPU. The input is usually a hash. |
| **The kernel**<br>`m-template-pure.cl` | The kernel is written in OpenCL. The kernel contains the cryptographic operations that generate the answer for a password candidate. |

### Step 1: Give your plugin a unique attack number

This number provides a unique identifier for your plugin. Choose a five-digit number. Hashcat uses it to recognize your plugin and start your attack.

Rename the templates:

1. Change `module_template.c` to `module_<number>.c`
2. Change `m-template-pure.cl` to `m<number>-pure.cl`

> **Tip**
>
> This number is used both in the file names and in the code. If you copy another developer's module and kernel to modify them, replace the number everywhere. Otherwise, you may get confusing error messages and your plugin might not work.

### Step 2: Configure the module

1. Put the `module_<number>.c` file in the `src/modules` folder. This folder also contains the module files for the other plugins.
2. Complete the configuration in your module. You can use the sample file `module_12345.c` as an example.

The following sections explain what to enter and where.

**Basic configuration of the module template**

```c
static const u32   ATTACK_EXEC     = ATTACK_EXEC_OUTSIDE_KERNEL;
static const u32   DGST_POS0       = 0;
static const u32   DGST_POS1       = 1;
static const u32   DGST_POS2       = 2;
static const u32   DGST_POS3       = 3;
static const u32   DGST_SIZE       = DGST_SIZE_4_4;
static const u32   HASH_CATEGORY   = HASH_CATEGORY_RAW_HASH;
static const char *HASH_NAME       = <<"enter a brief description of your attack here">>;
static const u64   KERN_TYPE       = <<"enter a number for your attack here">>;
static const u32   OPTI_TYPE       = OPTI_TYPE_ZERO_BYTE;
static const u64   OPTS_TYPE       = OPTS_TYPE_PT_GENERATE_LE;
static const u32   SALT_TYPE       = SALT_TYPE_EMBEDDED;
static const char *ST_PASS         = <<"enter your test password here">>;
static const char *ST_HASH         = <<"enter your test hash here">>;
```

Below the configuration, the template includes `hooks_common.c`. That file turns these values into the methods hashcat calls, so leave the include in place.

### Explanation

`static const u32 ATTACK_EXEC = ATTACK_EXEC_OUTSIDE_KERNEL;`

This means that the plugin is one of the relatively slow attack modes. You can read more about this option in 1.4 Outside and inside kernels.

`DGST_POS0, DGST_POS1, DGST_POS2, DGST_POS3`

These options specify the order in which hashcat verifies digest words. Some optimized implementations leave those words in a different order after the final step. In that case, you must specify the resulting order. The order is not relevant for this plugin because it checks for zeros.

`static const u32 DGST_SIZE = DGST_SIZE_4_4;`

This is the size of the hash we want to verify. In our example, we wish to verify the final 16 bytes for zeroes, so we have opted for 4x4 digest size.

> **Tip**
>
> DGST stands for 'digest' and is often used for hash functions and cryptography.

`static const u32 HASH_CATEGORY = HASH_CATEGORY_RAW_HASH;`

You must specify a category for each attack. Run hashcat with `--help` to see the available categories and choose the one best suited to your attack.

`static const char *HASH_NAME = <<"enter a brief description of your attack here">>;`

This should contain a short description that helps other developers understand the purpose of your attack.

`static const u64 KERN_TYPE = <<enter the attack number here>>;`

Enter the unique number you chose for your plugin here. It must be the same everywhere or your plugin will not work.

`OPTS_TYPE_PT_GENERATE_LE`

For this plugin, we selected an outside kernel. Passwords for an outside kernel are always generated in little-endian form. This is why the option says GENERATE_LE.

For the SHA engine, the password must be provided in big-endian (BE) form, so you would need to swap it on the GPU. Determine the required byte order in advance.

`SALT_TYPE_EMBEDDED`

You will decrypt a piece of data with the plugin. This option indicates that you will use your own data structure. It is not a standard 'salt'. Hashcat has a generic salt structure for that. For example, this struct can contain a master key, encrypted data, or something else that does not fit easily in the generic digest or salt structure.

`static const char *ST_PASS = <<"enter your test password here">>;`

This is the self-test password, which comes in handy during development. It is customary to use the password 'hashcat' here.

> **Tip**
>
> Hashcat always carries out a self-test first, and a failed self-test now ends the session: hashcat prints "Aborting session due to kernel self-test failure." and stops. Pass `--self-test-disable` to skip it while you are developing. The self-test is followed by autotuning, which can generate a lot of noise on the console and make your own print statements hard to find. Pass `-n 1` to keep autotuning quiet.

`static const char *ST_HASH = <<"enter your test hash here">>;`

Enter the hash for the test password 'hashcat' here. You can find this hash in the file 'example.hash'.

### Example module_12345.c

**Basic configuration in module_12345.c**

```c
static const u32   ATTACK_EXEC    = ATTACK_EXEC_OUTSIDE_KERNEL;
static const u32   DGST_POS0      = 0;
static const u32   DGST_POS1      = 1;
static const u32   DGST_POS2      = 2;
static const u32   DGST_POS3      = 3;
static const u32   DGST_SIZE      = DGST_SIZE_4_4;
static const u32   HASH_CATEGORY = HASH_CATEGORY_RAW_HASH;
static const char *HASH_NAME      = "Workshop Example";
static const u64   KERN_TYPE      = 12345;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE;
static const u64   OPTS_TYPE      = OPTS_TYPE_PT_GENERATE_LE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "dc1153d3069912c5ce8c4fc75797c5b4:10000:49493e63559ba3669b1b14ad958aaed1086433a1bcd2d1ac9df28ced1d14f810";
```

### Step 3: Define the struct

- Define your own struct
- Specify how much memory the struct requires
- Add the method to `module_init()`


**Example struct from module_12345.c**

```c
typedef struct workshop
{
  u32 encrypted_data[8];

} workshop_t;

u64 module_esalt_size (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED
const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t
*user_options_extra)
{
  const u64 esalt_size = (const u64) sizeof (workshop_t);

    return esalt_size;
}
```

#### Explanation

We have to define a struct that we can access in both the module and the kernel. It must contain 32 bytes of encrypted data so we can decrypt it on the GPU. The example above comes from module_12345.c.

In the configuration, we used `SALT_TYPE_EMBEDDED` to specify that we will use such a struct. The example illustrates how to define it. Since a u32 consists of 4 bytes and we have 32 bytes of encrypted data in all, we need a total of 8 x u32.

In addition to defining the struct, you must specify its size so hashcat allocates the required amount of memory. Enter the name of your struct in the method `module_esalt_size()`, in this case `workshop_t`. The example above shows this as well.

**Example init_module workshop module_12345.c**

```c
module_ctx->module_esalt_size                 = module_esalt_size;
```

Hashcat must also know that the `module_esalt_size()` method is in use. Assign the `module_esalt_size` method in `module_init()`. A method that `module_init()` does not assign keeps its default.

### Step 4: Define the temporary struct

- Define the temporary struct
- Specify how much memory the struct needs
- Add the method to `module_init()`

**Example struct tmps module_12345.c**

```c
typedef struct workshop_temp
{
  u32 digest_buf[4];

} workshop_temp_t;

u64 module_tmp_size (MAYBE_UNUSED const hashconfig_t *hashconfig,
MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const
user_options_extra_t *user_options_extra)
{
  const u64 tmp_size = (const u64) sizeof (workshop_temp_t);

    return tmp_size;
}

void module_init (module_ctx_t *module_ctx){
  module_ctx->module_tmp_size                      = module_tmp_size;
}
```

#### Explanation

The temporary struct (`tmps_t`) keeps data on the GPU for processing there. The workshop runs MD5 10,000 times, and this struct stores the intermediate results.

The temporary struct consists of 4xu32 because an MD5 hash consists of 16 bytes, so we need 4 x u32. We also specify the struct's size and assign the method in `module_init()` so hashcat knows which struct to use.

### Step 5: Add the hash_decode() method

1. Add the `hash_decode()` method. In this method, the input is parsed by the tokenizer and the salt and encrypted data are placed in the correct structure.

The method has two parts: the tokenizer and the subsequent processing of tokens:

**1. Tokenizer example from module_12345.c**

```c
int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED
void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf,
MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char
*line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

     workshop_t *workshop = (workshop_t *) esalt_buf;

     hc_token_t token;

     token.token_cnt = 3;

     // Salt
     token.len_min[0] = 32;
     token.len_max[0] = 32;
     token.sep[0]     = ':';
     token.attr[0]    = TOKEN_ATTR_VERIFY_LENGTH
                      | TOKEN_ATTR_VERIFY_HEX;

     // Rounds
     token.len_min[1] = 5;
     token.len_max[1] = 5;
     token.sep[1]     = ':';
     token.attr[1]    = TOKEN_ATTR_VERIFY_LENGTH
                      | TOKEN_ATTR_VERIFY_DIGIT;

     // Encrypted data
     token.len_min[2] = 64;
     token.len_max[2] = 64;
     token.sep[2]     = ':';
     token.attr[2]    = TOKEN_ATTR_VERIFY_LENGTH
                      | TOKEN_ATTR_VERIFY_HEX;

     const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

     if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  }
```

#### Explanation

**3 elements**

The tokenizer for the module consists of 3 elements:

- The salt
- The number of iterations
- The encrypted data

**Number of characters**

Every token specifies the minimum and maximum length of its element. Our salt consists of 16 bytes, which amounts to 32 hexadecimal characters. The encrypted data consists of 32 bytes, which amounts to 64 hexadecimal characters. The attribute `TOKEN_ATTR_VERIFY_HEX` states that these two elements must be interpreted as hexadecimal.

**Number of iterations**

Your plugin should run the hash through MD5 10,000 times. To accomplish this, the iteration count of 10,000 must be interpreted as decimal. We use the attribute `TOKEN_ATTR_VERIFY_DIGIT` for that check.

**Verification**

In the last step, the tokenizer checks that the hash meets these conditions. If the salt does not contain exactly 32 characters, or the hash does not contain exactly 3 elements, the system generates an error message.

**2. Processing of tokenizer example from module_12345.c**

```c
  // Salt information
  const u8 *salt_pos = token.buf[0];
  salt->salt_buf[0] = hex_to_u32(salt_pos + 0);
  salt->salt_buf[1] = hex_to_u32(salt_pos + 8);
  salt->salt_buf[2] = hex_to_u32(salt_pos + 16);
  salt->salt_buf[3] = hex_to_u32(salt_pos + 24);
  salt->salt_len = 16;

  // Number of rounds - salt-iter determines the number of times the loop() is called
  const u8 *rounds_pos = token.buf[1];
  salt->salt_iter = hc_strtoul ((const char *) rounds_pos, NULL, 10);

  // Encrypted data
  const u8 *encrypted_data_pos = token.buf[2];
  for(int index = 0; index < 8; index++)
  {
    workshop->encrypted_data[index] = hex_to_u32(encrypted_data_pos + (index * 8));
  }

  // We are using this to create a unique digest
  digest[0] = workshop->encrypted_data[0];
  digest[1] = workshop->encrypted_data[1];
  digest[2] = workshop->encrypted_data[2];
  digest[3] = workshop->encrypted_data[3];

  return (PARSER_OK);
```

#### Explanation

- To process the elements, you refer to a specific token buffer and then specify how to process it. In the example above, this translates to `hex_to_u32()` and `hc_strtoul()`.
- The salt and encrypted data are converted from hexadecimal characters to bytes, while the iteration count is converted from decimal. The values are stored in the corresponding structure fields for subsequent use.

> **Tip**
>
> Hashcat works primarily with u32 values. Each one contains 4 bytes.

> **Tip**
>
> Hashcat offers many tools for converting input. Look at other modules for examples, such as when you need base64 or want to import binary data.

### Step 6: Add the hash_encode() method

1. Add the hash_encode() method, which ensures that the result is converted to the
   correct hash format. Hashcat then compares the converted result against hashes
   already in the potfile.

This example of the method comes from module_12345.c. It converts the data in the
different structures back to the original hash format.

**module_hash_encode () example from module_12345.c**

```c
const u32 *digest = (const u32 *) digest_buf;

const workshop_t *workshop = (const workshop_t *) esalt_buf;

/* 64 hex characters - 32 bytes - encdata */
u8 encrypted_data[32];
memcpy (encrypted_data, workshop->encrypted_data, sizeof(workshop->encrypted_data));
u8 hex_encrypted_data[64 + 1] = { 0 };
for (u32 i = 0, j = 0; i < 32; i++, j += 2)
{
  u8_to_hex (encrypted_data[i], hex_encrypted_data + j);
}

const int line_len = snprintf (line_buf, line_size, "%08x%08x%08x%08x:10000:%s",
byte_swap_32(salt->salt_buf[0]),
byte_swap_32(salt->salt_buf[1]),
byte_swap_32(salt->salt_buf[2]),
byte_swap_32(salt->salt_buf[3]),
hex_encrypted_data);

return line_len;
```

**Explanation**

- We retrieve the 3 elements inserted in the various structures by
  module_hash_decode() and convert them to the same format as the input.
- The binary elements are converted from bytes to hexadecimal so hashcat can write
  them to the console and to the potfile. The number of iterations written to the
  output is hardcoded for simplicity. It is important to stick to the same order
  and structure as the input, or else the verification of cracked hashes will not
  work.

> **Tip**
>
> Hashcat uses a potfile to store hashes and their cracked passwords. This prevents
> hashcat from repeating work for a hash that has already been cracked.

### Step 7: Add the init () method

1. Add the module_init() method. This is the last method and is always positioned at the
   end of the module. It starts with `module_init_common()`, which registers the
   configuration from Step 2. After that, you assign every other method the module
   implements. All other methods keep their default.

**Example module_init()**

```c
void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  module_ctx->module_esalt_size               = module_esalt_size;
  module_ctx->module_hash_decode              = module_hash_decode;
  module_ctx->module_hash_encode              = module_hash_encode;
  module_ctx->module_tmp_size                 = module_tmp_size;
}
```

We have explained the most commonly used methods, and you have added them to your
own module. Only a few steps remain in the workshop.

### Step 8: Gone through all of the steps? Let's compile

1. Compile and test your module.

Your module is now ready. You can leave the kernel empty for now. It is worth
compiling hashcat at this point to check for compilation errors and ensure that the
input data is processed correctly.

To do this, print the first 8 bytes of your encrypted data in module_hash_decode():

**Example print statement in the module**

```c
printf("Printing the first 8 bytes of your data : %08X %08X \n", workshop->encrypted_data[0], workshop->encrypted_data[1]);
```

Compile hashcat and start an attack with a small brute-force mask. You have not yet
completed the kernel, so the attack will not actually start. Hashcat still prints the input
of the self-test hash you specified, allowing you to check it against your reference
implementation.

**Example command line**

```bash
./hashcat -a 3 -m 12345 docs/plugin-development-workshop/example.hash ?l?l
```

> **Tip**
>
> Before compiling, check that you completed all parts correctly. Use the example file
> module_12345.c for this. Fix any compilation errors before starting on the kernel.

## 4. The kernel

If the compilation succeeded, you can now start working on the kernel.

### Step 9: Rename the template

You will create an outside kernel for the workshop. A blank template is already
available in the kernel file 'm-template-pure.cl'.

- Add your unique hash-mode number to the file name. This is the number you chose in
  step 1 of this chapter.
- Move the file to the OpenCL folder in hashcat.

### Step 10: Split your implementation

An outside kernel usually contains a relatively slow cryptographic algorithm. To keep
the GPU responsive, the work is split into 3 stages: init(), loop() and comp().

The names indicate what happens in each of the stages:

- The init() stage prepares the algorithm
- The loop() stage repeats the required operations
- The compare() stage checks whether the password has been cracked

> **Tip**
>
> When creating your own plugin, determine which part of the algorithm belongs in
> loop(). That part can run several times, which also shows what must come before and
> after it.

You can split the reference implementation as follows:

|  |  |
| --- | --- |
| init() | Create the first MD5 from the password and salt. |
| loop() | Run the first MD5 result through MD5 another 10,000 times to generate the AES-key. |
| comp() | Decrypt the encrypted data using the AES-key and check whether decryption succeeded. |

### Step 11: Copy the structs

1. Copy the defined structs from your module to the kernel. This ensures that you can
   also use the structs on the GPU.

Keep the struct definitions synchronized between the module and the kernel because
hashcat does not synchronize them automatically.

**Example of the struct esalt and tmps**

```c
typedef struct workshop
{
  u32 encrypted_data[8];

} workshop_t;

typedef struct workshop_temp
{
  u32 digest_buf[4];

} workshop_temp_t;
```

### Step 12: Insert your attack number in the kernel

- Insert your unique hash-mode number into each method so hashcat knows that it
  belongs to the module with the same number.

**Example init(), loop() and comp() from mempty_pure.cl**

```c
KERNEL_FQ KERNEL_FA void m<number>_init (KERN_ATTR_TMPS_ESALT (workshop_temp_t, workshop_t))
{
}

KERNEL_FQ KERNEL_FA void m<number>_loop (KERN_ATTR_TMPS_ESALT (workshop_temp_t, workshop_t))
{
}

KERNEL_FQ KERNEL_FA void m<number>_comp (KERN_ATTR_TMPS_ESALT (workshop_temp_t, workshop_t))
{
}
```

**Explanation**

- All three methods include "KERN_ATTR_TMPS_ESALT (workshop_temp_t, workshop_t))". It must be present in all three so hashcat can access your specific structs.

> **Tip**
>
> Good to know: hashcat manages the generation and distribution of passwords. Hashcat processes an entire block of passwords before starting on the next block.

### Step 13: Enter the init() method

- Make sure that the password and salt in the init() are run through MD5 and the first four bytes are replaced with 0, 1, 2, 3.

Use the example from the m12345-pure.cl kernel to see how this should be done.

**Example init() m12345-pure.cl**

```c
KERNEL_FQ KERNEL_FA void m12345_init (KERN_ATTR_TMPS_ESALT (workshop_temp_t, workshop_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  md5_ctx_t ctx;

  md5_init (&ctx);

  md5_update_global (&ctx, pws[gid].i, pws[gid].pw_len);

  md5_update_global (&ctx, salt_bufs[SALT_POS_HOST].salt_buf, salt_bufs[SALT_POS_HOST].salt_len);

  md5_final (&ctx);

  char *replace=(char*)&ctx.h[0];
  replace[0] = 0;
  replace[1] = 1;
  replace[2] = 2;
  replace[3] = 3;

  tmps[gid].digest_buf[0] = ctx.h[0];
  tmps[gid].digest_buf[1] = ctx.h[1];
  tmps[gid].digest_buf[2] = ctx.h[2];
  tmps[gid].digest_buf[3] = ctx.h[3];
}
```

**Explanation**

- Most kernel methods start with a guard that checks whether the gid (global id) is below a specific value. In hashcat, the gid refers to a specific password. You write the kernel as if it processes a single password.
- This kernel uses the MD5 implementation already available in hashcat.
- The code pws[gid] refers to a specific password: pws[gid].i is the password and pws[gid].pw_len is the password length.
- In replace, you can see that the first four bytes of the MD5 are overwritten.
- The result is inserted in our tmp_t struct by using the gid. This is how hashcat knows which MD5 hash goes with what password.

> **Tip**
>
> Very convenient! Hashcat contains a comprehensive cryptographic library that you can use.

### Step 14: Adjust the loop() method

- Insert the code that runs the hash through the MD5 engine multiple times. For the workshop, the loop runs 10,000 times.

**Example of the loop()**

```c
KERNEL_FQ KERNEL_FA void m12345_loop (KERN_ATTR_TMPS_ESALT (workshop_temp_t, workshop_t))
{
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  u32 digest[16] = { 0 };

  digest[0] = tmps[gid].digest_buf[0];
  digest[1] = tmps[gid].digest_buf[1];
  digest[2] = tmps[gid].digest_buf[2];
  digest[3] = tmps[gid].digest_buf[3];

  for (u32 index = 0; index < LOOP_CNT; index++)
  {
    md5_ctx_t ctx;

    md5_init (&ctx);

    md5_update (&ctx, digest, 16);

    md5_final (&ctx);

    digest[0] = ctx.h[0];
    digest[1] = ctx.h[1];
    digest[2] = ctx.h[2];
    digest[3] = ctx.h[3];
  }

  tmps[gid].digest_buf[0] = digest[0];
  tmps[gid].digest_buf[1] = digest[1];
  tmps[gid].digest_buf[2] = digest[2];
  tmps[gid].digest_buf[3] = digest[3];
}
```

**Explanation**

- At the start of each loop, hashcat reads the intermediate value from the tmp_t struct.
- At the end of the loop, the new MD5 value is written back to the tmp_t struct for the next cycle. Hashcat triggers the loop until it has run 10,000 times in all.

### Step 15: Fill the comp()

- Enter the code to decrypt the data with AES-128-CBC and verify it for zeros.

The comp() method does several things. The explanation divides its code and comments into three parts.

**Part 1: Copying the AES tables**

```c
KERNEL_FQ KERNEL_FA void m12345_comp (KERN_ATTR_TMPS_ESALT (workshop_temp_t, workshop_t))
{

  const u64 lid = get_local_id (0);
  const u64 gid = get_global_id (0);
  const u64 lsz = get_local_size (0);

  /**
   * Copy the shared aes-tables
   */
  #ifdef REAL_SHM

  LOCAL_VK u32 s_td0[256];
  LOCAL_VK u32 s_td1[256];
  LOCAL_VK u32 s_td2[256];
  LOCAL_VK u32 s_td3[256];
  LOCAL_VK u32 s_td4[256];

  LOCAL_VK u32 s_te0[256];
  LOCAL_VK u32 s_te1[256];
  LOCAL_VK u32 s_te2[256];
  LOCAL_VK u32 s_te3[256];
  LOCAL_VK u32 s_te4[256];

  for (u32 i = lid; i < 256; i += lsz)
  {
    s_td0[i] = td0[i];
    s_td1[i] = td1[i];
    s_td2[i] = td2[i];
    s_td3[i] = td3[i];
    s_td4[i] = td4[i];

    s_te0[i] = te0[i];
    s_te1[i] = te1[i];
    s_te2[i] = te2[i];
    s_te3[i] = te3[i];
    s_te4[i] = te4[i];
  }

  SYNC_THREADS ();

  #else

  CONSTANT_AS u32a *s_td0 = td0;
  CONSTANT_AS u32a *s_td1 = td1;
  CONSTANT_AS u32a *s_td2 = td2;
  CONSTANT_AS u32a *s_td3 = td3;
  CONSTANT_AS u32a *s_td4 = td4;

  CONSTANT_AS u32a *s_te0 = te0;
  CONSTANT_AS u32a *s_te1 = te1;
  CONSTANT_AS u32a *s_te2 = te2;
  CONSTANT_AS u32a *s_te3 = te3;
  CONSTANT_AS u32a *s_te4 = te4;

  #endif

  if (gid >= GID_CNT) return;
```

**Explanation**

- The section on init() explained why we usually put everything below the guard. This case is an exception.
- AES decryption uses tables that must be copied onto the GPU. A group of GPU threads can collaborate to prepare them. This preparation requires every thread, not just those allocated to a password, so the gid is not checked until after the copy.

**Part 2: Decryption**

```c
  // aeskey = first 16 bytes of decrypted_crypt_key
  u32 aes_key[4];
  aes_key[0] = tmps[gid].digest_buf[0];
  aes_key[1] = tmps[gid].digest_buf[1];
  aes_key[2] = tmps[gid].digest_buf[2];
  aes_key[3] = tmps[gid].digest_buf[3];

  // iv = only zeroes
  u32 iv[4] = { 0 };

  u32 local_encrypted_data[4];
  local_encrypted_data[0] = esalt_bufs[DIGESTS_OFFSET_HOST].encrypted_data[0];
  local_encrypted_data[1] = esalt_bufs[DIGESTS_OFFSET_HOST].encrypted_data[1];
  local_encrypted_data[2] = esalt_bufs[DIGESTS_OFFSET_HOST].encrypted_data[2];
  local_encrypted_data[3] = esalt_bufs[DIGESTS_OFFSET_HOST].encrypted_data[3];

  u32 decrypted_data[8] = {0}; // 32 bytes
  u32 ks[44];

  aes128_set_decrypt_key (ks, aes_key, s_te0, s_te1, s_te2, s_te3, s_td0, s_td1, s_td2, s_td3);

  aes128_decrypt (ks, local_encrypted_data, decrypted_data, s_td0, s_td1, s_td2, s_td3, s_td4);
```

**Explanation**

- Hashcat retrieves the data required for decryption. In this case, that is the generated `aes_key` from the `tmp_t` struct and the encrypted data from our own struct, the esalt. If multiple hashes are attacked simultaneously, `DIGESTS_OFFSET_HOST` refers to the correct esalt.
- The AES-128-CBC decryption uses the tables copied above. The result is placed in `decrypted_data[4]`.

### Part 3: Checking the result

```c
if ((decrypted_data[0] == 0) && (decrypted_data[1] == 0) && (decrypted_data[2] == 0) && (decrypted_data[3] == 0))
{
  if (hc_atomic_inc (&hashes_shown[DIGESTS_OFFSET_HOST]) == 0)
  {
    mark_hash (plains_buf, d_return_buf, SALT_POS_HOST, DIGESTS_CNT, 0, DIGESTS_OFFSET_HOST + 0, gid, 0, 0, 0);
  }
}
```

**Explanation**

- In this last step, hashcat checks whether decryption succeeded and the correct password was found. It checks whether the first 16 bytes (first 4 elements of `decrypted_data`) equal 0.
- Checking the first 16 bytes makes the probability of a false positive very small, so we do not have to check all 32 bytes of the decrypted data.
- The `mark_hash()` method records that the hash was found and which password is associated with it.

## Ready? Let's attack!

After executing and verifying every step, compile hashcat and run your own attack. You may get compilation errors on the first attempt, which is entirely normal. Read the error messages and update your code accordingly.

Do not hesitate to look at the examples and use them if you do not know what to do. The idea is for you to end up with a working plugin, not to get bogged down by the syntax of OpenCL or C.

### Tip: Use print lines

During development, check the result of each step and confirm that its byte sequence is correct for the next one. Print statements can show exactly where a result first goes wrong and where you need to edit the code.

Example print statement in the console

```c
printf("Printing your hash here : %08X %08X \n", ctx.h[0], ctx.h[1]);
```

> **Tip**
>
> Autotuning generates a lot of noise on the console if you use print lines. Pass `--self-test-disable` together with `-n 1`: the first skips the self-test, which would otherwise end the session while your kernel is incomplete, and the second pins the kernel accel so autotuning has nothing to search. This lets you check that your input, your output and your byte order are right without a lot of noise.

## Conclusion!

You have now worked through all of the steps needed to add a plugin to hashcat. We want to add two final bits of advice.

1. Always get your plugin working correctly before doing anything else. Do not focus too much on performance at first. Getting the right answer is what matters.
2. Once your plugin works, you can focus on performance. Password cracking is computationally intensive. A faster plugin means shorter cracking times, which makes your attack more practical.

> **Tip**
>
> You can improve performance by optimizing the cryptographic algorithm, GPU memory usage and low-level details. If you do not know where to start, look at a similar plugin in hashcat to see what performance may be achievable.

Have any questions or ideas? Or would you like us to assist you? Feel free to let us know!

Pelle & Ewald

https://github.com/fse-a

## Vital hashcat terminology

| Term | Meaning |
| --- | --- |
| Hash mode | 'Hash mode' means the method or algorithm used to convert passwords to hash values. You need to know a password's hash mode to target your attack. Different applications and systems use different hash algorithms to store and validate passwords. |
| Kernel | OpenCL code that runs on the GPU and contains most of the cryptographic operations required to generate the correct result. |
| Module | C code containing your plugin's configuration, such as its description, length and self-test hash. |
| Plugin | The term used here for your attack. A plugin always contains at least a kernel and a module, and it may include additional tooling. |
| Temporary structure (tmp_t) | The struct used to share data between kernel methods and store intermediate results. It is intended exclusively for use on the GPU. |
| Embedded salt structure (workshop_t) | The struct used to copy data from the CPU to the GPU for use there. It can hold encrypted data or a key needed at a specific verification stage. |
