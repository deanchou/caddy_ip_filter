# Caddy IP Filter Module

This module provides an IP filter middleware for Caddy, enabling you to block or allow requests based on the client's IP address.

## Features

- **Support for IPv4 and IPv6**: Works seamlessly with both IP address versions.
- **Flexible IP Definitions**: Supports single IP addresses (e.g., `192.168.1.1`), CIDR ranges (e.g., `192.168.1.0/24`), and Subnet masks.
- **Remote List Support**: Fetch allow/block lists from a URL.
- **Dynamic Updates**: Automatically updates IP lists at a configurable interval.
- **Header Support**: Trust `X-Forwarded-For` and `X-Real-IP` headers to identify the client's IP address.

## IP List File Format

The IP list file should contain one IP address, CIDR range, or Subnet mask per line.

```
1.1.1.1
8.8.8.8
103.31.200.0/22
103.218.216.0/22
2405:f080:1000::/38
2405:f080:1400::/47
```

## Caddyfile Configuration

```caddyfile
:80 {
    route {
        ip_filter {
            # Fetch the block list from a URL or local file
            block_ip_list /var/block_ips.txt
            # block_ip_list https://example.com/block_ips.txt
            
            # Fetch the allow list from a URL or local file
            allow_ip_list /var/allow_ips.txt
            # allow_ip_list https://example.com/allow_ips.txt
            
            # Set the update interval for the IP lists
            interval 1h
            
            # Set the timeout for fetching remote IP lists
            timeout 10s
            
            # Trust the X-Forwarded-For and X-Real-IP headers
            trust_x_forwarded_for
            trust_x_real_ip
        }

        reverse_proxy localhost:8080
    }

    log {
        output file /var/log/caddy/test.log
    }
}
```

## Parameters

| Name                  | Description                                                                                                | Type     | Default    |
|-----------------------|------------------------------------------------------------------------------------------------------------|----------|------------|
| `block_ip_list`       | Path or URL to the block list file.                                                                        | `string` | `""`       |
| `allow_ip_list`       | Path or URL to the allow list file.                                                                        | `string` | `""`       |
| `interval`            | The interval at which to update the IP lists.                                                              | `duration` | `1h`       |
| `timeout`             | The timeout for fetching remote IP lists.                                                                  | `duration` | `0s`       |
| `trust_x_forwarded_for` | Trust the `X-Forwarded-For` header to identify the client's IP address. By default, this is disabled.      | `bool`   | `false`    |
| `trust_x_real_ip`     | Trust the `X-Real-IP` header to identify the client's IP address. By default, this is disabled.            | `bool`   | `false`    |

**Note**: If neither `trust_x_forwarded_for` nor `trust_x_real_ip` is enabled, the module will use the remote address of the connection to identify the client's IP address.

