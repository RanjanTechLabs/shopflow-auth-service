# ShopFlow Auth Service

Set `JWT_SECRET` to a private, random secret of at least 32 bytes before starting
the service. For local PowerShell development:

```powershell
$secretBytes = New-Object byte[] 48
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($secretBytes)
$env:JWT_SECRET = [Convert]::ToBase64String($secretBytes)
.\mvnw.cmd spring-boot:run
```

Registration accepts only `name`, `email`, and `password`; new users always
receive the `USER` role. User responses never include password hashes. The user
list is admin-only, while individual user records can be read, updated, or
deleted only by that user or an admin. Admin privileges must be assigned through
a trusted administrative process, not through public registration or profile
updates.
