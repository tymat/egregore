# IRC challenge-response auth - client helpers

Egregore bots accept three commands over IRC (channel or query), the successor of wraith's `/msg bot auth` flow:

| Command | Meaning |
|---|---|
| `auth?` | Discovery: does my hostmask map to an account? |
| `auth <password>` | Password login (hostmask must match an account) |
| `+auth <hmac>` | Answer the challenge with `HMAC-SHA256(ircsecret, challenge)` hex |
| `unauth` | Drop the session |

Sessions expire after 60 seconds idle. A bad `+auth` response gets your hostmask ignored for an hour (replay-proof).

## Setup (once, in the web UI)

Set your account's IRC secret under profile -> *IRC secret* (e.g. `openssl rand -hex 32`). The secret never leaves the hub.

## irssi

Add to `~/.irssi/config` or run:

```
/script load egregore_auth.pl
```

`egregore_auth.pl`:

```perl
# Egregore IRC challenge auth for irssi.
# Usage: /egauth <botnick> <password>
use Irssi;
use Digest::SHA qw(hmac_sha256_hex);
our $VERSION = '1.0';

sub egauth {
    my ($bot, $pass) = @_;
    Irssi::server_send_message($bot, "auth $pass");
    Irssi::signal_add_last('message private' => sub {
        my ($server, $data, $nick) = @_;
        if ($nick eq $bot && $data =~ /^challenge (\S+)$/) {
            my $secret = Irssi::settings_get_str('egregore_secret');
            $server->send_message($bot, '+auth ' . hmac_sha256_hex($secret, $1));
        }
    });
}

Irssi::command_bind('egauth', 'egauth');
Irssi::settings_add_str('misc', 'egregore_secret', 'CHANGE_ME');
```

(Set `/set egregore_secret <your irc secret>` first.)

## weechat

`egregore_auth.py` in `~/.local/share/weechat/python/`:

```python
# Egregore IRC challenge auth for weechat.
# Usage: /egauth <botnick> <password>
import hmac, hashlib
import weechat

def egauth(data, buffer, args):
    bot, password = args.split(maxsplit=1)
    weechat.command(buffer, f"/msg {bot} auth {password}")
    weechat.hook_signal("*,irc_in2_privmsg", "on_privmsg", bot)
    return weechat.WEECHAT_RC_OK

def on_privmsg(data, signal, formatted):
    server, event = signal.split(',')
    nick, msg = event.split(' :', 1)[0].lstrip(':').split('!', 1)[0], event.split(' :', 1)[1]
    if nick != data and msg.startswith('challenge '):
        secret = weechat.config_get_plugin('secret')
        challenge = msg.split(' ', 1)[1]
        digest = hmac.new(secret.encode(), challenge.encode(), hashlib.sha256).hexdigest()
        weechat.command('', f"/msg {nick} +auth {digest}")
    return weechat.WEECHAT_RC_OK

weechat.register('egregore_auth', 'egregore', '1.0', 'BSD-3', 'IRC challenge auth', '', '')
weechat.hook_command('egauth', 'authenticate to an egregore bot', '<botnick> <password>', '', '',
                     'egauth', '')
```

(Set `/set plugins.var.python.egregore_auth.secret <your irc secret>`.)

## How the digest is computed

```
response = hex( HMAC-SHA256( key = irc_secret, msg = challenge ) )
```

`challenge` is the 50-character string the bot sends verbatim after `challenge `; the response is the lowercase hex digest.

