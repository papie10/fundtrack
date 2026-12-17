import { IsString, MaxLength, MinLength } from 'class-validator';

export class ChangePasswordDto {
  @IsString()
  @MinLength(1)
  @MaxLength(200)
  currentPassword!: string;

  // At least 12 characters. The upper limit stops huge inputs from
  // making the password hashing slow.
  @IsString()
  @MinLength(12, { message: 'The new password must be at least 12 characters.' })
  @MaxLength(128)
  newPassword!: string;
}