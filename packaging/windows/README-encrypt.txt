Dead Drop Encrypt for Windows

DeadDropEncrypt.exe        opens the window
deaddrop-encrypt-cli.exe   the same for the command line:
                           deaddrop-encrypt-cli KEYFILE FILE [OUT]

Encrypts a file for a Dead drop box. Get the public key from the drop box
page, and upload the resulting .pgp file there. If the public key contains the
address of the drop box, this program can also send the file. It uses the
network only when you press Send or give --send, and stores nothing besides
the encrypted file.
