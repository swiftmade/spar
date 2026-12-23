import { readFile } from 'node:fs/promises';
import { Controller, Get, Header, NotFoundException } from '@nestjs/common';

/** Written beside the server when the image is built, by scripts/open-source.mjs. */
const LIST = new URL('../../open-source.json', import.meta.url);

@Controller('api/open-source')
export class OpenSourceController {
  /** The software inside spar and its licenses. */
  @Get()
  @Header('content-type', 'application/json')
  async list(): Promise<string> {
    return readFile(LIST, 'utf8').catch(() => {
      throw new NotFoundException('This copy of spar was built without its license list. Run: node scripts/open-source.mjs');
    });
  }
}
