<?php

/**
 * A local HTTPS application that answers badly, for tests of the transport's real HTTP client.
 *
 * Arguments: a PEM file with its certificate and key, a log that gets one operation a line, and a
 * JSON object of operation => `trickle_headers`, `trickle_body`, `flood`, or a complete body to answer
 * with at once. Prints its port, then serves one connection at a time until it is killed.
 */
[, $pem, $log, $answers] = $argv;
$answers = json_decode($answers, true, 64, JSON_THROW_ON_ERROR);
$server = stream_socket_server('tls://127.0.0.1:0', context: stream_context_create(['ssl' => ['local_cert' => $pem]]));
echo parse_url('tls://'.stream_socket_get_name($server, false), PHP_URL_PORT), "\n";

while (true) {
    $connection = @stream_socket_accept($server, 60);
    if ($connection === false) {
        continue;
    }
    $request = '';
    while (! feof($connection) && ! str_ends_with($request, '}')) {
        $request .= fread($connection, 8192);
    }
    $operation = json_decode((string) strstr($request, '{'), true)['operation'] ?? 'none';
    file_put_contents($log, $operation."\n", FILE_APPEND);
    $answer = $answers[$operation];
    stream_set_blocking($connection, false);
    if ($answer === 'trickle_headers' || $answer === 'trickle_body') {
        fwrite($connection, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n".($answer === 'trickle_body' ? "Content-Length: 1000\r\n\r\n" : 'X-Padding: '));
        for ($sent = 0; $sent < 100 && ! closed($connection); $sent++) {
            @fwrite($connection, ' ');
            usleep(50_000);
        }
    } elseif ($answer === 'flood') {
        // No declared length, so only the bytes received can stop it.
        fwrite($connection, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n");
        while (! closed($connection)) {
            @fwrite($connection, str_repeat(' ', 8192));
            usleep(1_000);
        }
    } else {
        fwrite($connection, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: ".strlen($answer)."\r\n\r\n".$answer);
    }
    fclose($connection);
}

/** @param  resource  $connection */
function closed($connection): bool
{
    @fread($connection, 1);

    return feof($connection);
}
