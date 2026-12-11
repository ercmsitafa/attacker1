import { NETWORK_AND_WEB_COURSES } from './coursesNetworkAndWeb';
import { SOC_CRYPTO_CLOUD_BINARY_COURSES, SKILL_PATHS as CORE_SKILL_PATHS } from './coursesSocCryptoCloudBinary';
import { WIRELESS_IOT_AI_COURSES, EXTRA_SKILL_PATHS } from './coursesWirelessIotAi';
import { SYSTEMS_AD_DFIR_COURSES, SYSTEMS_SKILL_PATH } from './coursesSystemsAdDfir';
import { EMERGING_TWENTY_PART1 } from './coursesEmergingTwentyPart1';
import { EMERGING_TWENTY_PART2, EMERGING_TWENTY_SKILL_PATHS } from './coursesEmergingTwentyPart2';
import {
  ADVANCED_EXPANSION_COURSES,
  ADVANCED_EXPANSION_SKILL_PATH,
} from './coursesAdvancedExpansion';
import { Course, SkillPath } from '../types/curriculum';

export const ALL_COURSES: Course[] = [
  ...NETWORK_AND_WEB_COURSES,
  ...SOC_CRYPTO_CLOUD_BINARY_COURSES,
  ...WIRELESS_IOT_AI_COURSES,
  ...SYSTEMS_AD_DFIR_COURSES,
  ...EMERGING_TWENTY_PART1,
  ...EMERGING_TWENTY_PART2,
  ...ADVANCED_EXPANSION_COURSES,
];

export const SKILL_PATHS: SkillPath[] = [
  ...CORE_SKILL_PATHS,
  ...EXTRA_SKILL_PATHS,
  SYSTEMS_SKILL_PATH,
  ...EMERGING_TWENTY_SKILL_PATHS,
  ADVANCED_EXPANSION_SKILL_PATH,
];

export function getCourseById(courseId: string): Course | undefined {
  return ALL_COURSES.find((c) => c.id === courseId);
}
