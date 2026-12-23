import { existsSync } from 'node:fs';
import { Controller, Get, Module, type DynamicModule } from '@nestjs/common';
import { APP_GUARD } from '@nestjs/core';
import { ServeStaticModule } from '@nestjs/serve-static';
import { AuthController } from './auth/auth.controller.js';
import { AuthService } from './auth/auth.service.js';
import { Public, SessionGuard } from './auth/session.guard.js';
import type { Config } from './config.js';
import { CoreModule } from './core.module.js';
import { DbModule } from './db/db.module.js';
import { GitHubAppService } from './github/github-app.service.js';
import { GitHubController } from './github/github.controller.js';
import { SyncService } from './github/sync.service.js';
import { ReviewService } from './reviews/review.service.js';
import { AssetsController } from './scans/assets.controller.js';
import { FreshnessService } from './advisories/freshness.service.js';
import { OsvService } from './advisories/osv.service.js';
import { LicensesService } from './licenses/licenses.service.js';
import { PackagesController } from './packages/packages.controller.js';
import { AlertsService } from './alerts/alerts.service.js';
import { DomainsController } from './domains/domains.controller.js';
import { ExplainController } from './explain/explain.controller.js';
import { ExplainService } from './explain/explain.service.js';
import { EolService } from './hosts/eol.service.js';
import { AgentController, HostsController } from './hosts/hosts.controller.js';
import { HostsService } from './hosts/hosts.service.js';
import { DomainsService } from './domains/domains.service.js';
import { FindingsStore } from './scans/findings-store.js';
import { IssuesService } from './scans/issues.service.js';
import { OverviewController } from './scans/overview.controller.js';
import { OpenSourceController } from './open-source/open-source.controller.js';
import { PentestController } from './pentest/pentest.controller.js';
import { PentestService } from './pentest/pentest.service.js';
import { ProjectsController } from './scans/projects.controller.js';
import { IntelService } from './scans/intel.service.js';
import { IgnoreRulesService } from './scans/ignore-rules.js';
import { IssuesController } from './scans/issues.controller.js';
import { ReleasesService } from './releases/releases.service.js';
import { ScanService } from './scans/scan.service.js';
import { SettingsController } from './settings/settings.controller.js';
import { SettingsService } from './settings/settings.service.js';

@Controller('api/health')
class HealthController {
  @Public()
  @Get()
  health() {
    return { ok: true };
  }
}

@Module({})
export class AppModule {
  static forRoot(config: Config): DynamicModule {
    // The built UI is served from the same process, so one container is the whole product.
    const web = existsSync(config.webDist)
      ? [ServeStaticModule.forRoot({ rootPath: config.webDist, exclude: ['/api/{*path}'] })]
      : [];
    return {
      module: AppModule,
      imports: [CoreModule.forRoot(config), DbModule, ...web],
      controllers: [HealthController, AuthController, SettingsController, GitHubController, AssetsController, IssuesController, PackagesController, ProjectsController, OverviewController, DomainsController, HostsController, AgentController, ExplainController, PentestController, OpenSourceController],
      providers: [
        AuthService,
        SettingsService,
        GitHubAppService,
        SyncService,
        ScanService,
        IgnoreRulesService,
        ReleasesService,
        IntelService,
        ReviewService,
        IssuesService,
        FindingsStore,
        DomainsService,
        HostsService,
        OsvService,
        LicensesService,
        AlertsService,
        FreshnessService,
        EolService,
        ExplainService,
        PentestService,
        { provide: APP_GUARD, useClass: SessionGuard },
      ],
    };
  }
}
