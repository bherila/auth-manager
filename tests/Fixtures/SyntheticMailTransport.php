<?php

namespace Tests\Fixtures;

use RuntimeException;
use Symfony\Component\Mailer\SentMessage;
use Symfony\Component\Mailer\Transport\AbstractTransport;

/**
 * A delivering mailer for tests: it accepts every message and reports a known Message-ID, the way
 * an API transport reports the provider's own id, or refuses everything when told to.
 */
final class SyntheticMailTransport extends AbstractTransport
{
    /** @var list<string> Message-IDs handed out, oldest first, as the transport spelled them */
    public array $messageIds = [];

    public bool $refuse = false;

    protected function doSend(SentMessage $message): void
    {
        if ($this->refuse) {
            throw new RuntimeException('The synthetic relay refused the message.');
        }
        $id = sprintf('<Synthetic-%d@relay.example.test>', count($this->messageIds) + 1);
        $message->setMessageId($id);
        $this->messageIds[] = $id;
    }

    public function __toString(): string
    {
        return 'synthetic://relay';
    }
}
